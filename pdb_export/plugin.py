"""Binary Ninja registration: settings and the Export PDB command."""

from __future__ import annotations

import json
from typing import Any, Callable

import binaryninja
from binaryninja import BackgroundTaskThread, PluginCommand, Settings, log_error, log_info, log_warn

from . import bn_adapter
from .core.errors import PdbExportError
from .core.models import ExportLevel

TITLE = "PDB Export"
SETTINGS_GROUP = "pdb_export"
SCOPE_KEY = f"{SETTINGS_GROUP}.scope"
DATA_KEY = f"{SETTINGS_GROUP}.includeData"
ALL_TYPES_KEY = f"{SETTINGS_GROUP}.allTypes"

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (SCOPE_KEY, {
        "title": "Export Scope",
        "type": "string",
        "default": ExportLevel.TYPES.value,
        "enum": [level.value for level in ExportLevel],
        "enumDescriptions": [
            "Public symbols only: function and variable names at their addresses.",
            "Public symbols, plus function records with prototypes and global variable records with their types "
            "(structures, unions and enumerations are named but their members are not described).",
            "Everything above, plus the members of the structures, unions and enumerations and a typedef record for "
            "each named type, so 'dt' can show them: the view's user types and every type the exported functions, "
            "variables and user types refer to (all of the view's types with Export All Types).",
        ],
        "description": "How much of the analysis the exported PDB describes.",
    }),
    (DATA_KEY, {
        "title": "Export Data Variables",
        "type": "boolean",
        "default": True,
        "description": "Export named data variables (as public symbols and, with prototypes or types, as global "
                       "variable records with their types) in addition to functions.",
    }),
    (ALL_TYPES_KEY, {
        "title": "Export All Types",
        "type": "boolean",
        "default": False,
        "description": "With the types scope, describe every named type of the view, including the System Types "
                       "Binary Ninja added from the platform, type libraries, debug info and analysis (often "
                       "thousands). Off: the view's user types and every type the exported functions, variables and "
                       "user types refer to.",
    }),
)

_REGISTERED = False


def _is_valid(bv: Any) -> bool:
    try:
        return bv is not None and bv.arch is not None
    except Exception:  # noqa: BLE001 - a broken view is simply not exportable
        return False


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        # Binary Ninja returns False for a key that is already registered (a second install of the plugin).
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            log_warn(f"{TITLE}: could not register setting {key}")


def load_options(bv: Any = None) -> bn_adapter.ExportOptions:
    """Export options from the current settings (falling back to the defaults)."""
    defaults = bn_adapter.ExportOptions()
    settings = Settings()
    try:
        level = ExportLevel(str(settings.get_string(SCOPE_KEY, bv)))
    except Exception:  # noqa: BLE001 - unregistered or unknown value: the default
        level = defaults.level
    try:
        include_data = bool(settings.get_bool(DATA_KEY, bv))
    except Exception:  # noqa: BLE001
        include_data = defaults.include_data
    try:
        all_types = bool(settings.get_bool(ALL_TYPES_KEY, bv))
    except Exception:  # noqa: BLE001
        all_types = defaults.all_types
    return bn_adapter.ExportOptions(level, include_data, all_types)


def _message(text: str, icon: Any) -> Any:
    return binaryninja.show_message_box(TITLE, text, binaryninja.MessageBoxButtonSet.OKButtonSet, icon)


Job = Callable[[bn_adapter.Progress], bn_adapter.ExportReport]


class ExportTask(BackgroundTaskThread):
    """Runs one export off the UI thread with progress; it can be cancelled from Binary Ninja's task list.

    ``outcome`` is ``"done"``, ``"cancelled"``, ``"not_exportable"`` or ``"failed"``.
    """

    def __init__(self, job: Job) -> None:
        BackgroundTaskThread.__init__(self, f"{TITLE}: exporting...", True)
        self.job = job
        self.report: bn_adapter.ExportReport | None = None
        self.error: str | None = None
        self.outcome: str | None = None

    def _update_progress(self, message: str) -> None:
        if self.cancelled:
            raise bn_adapter.ExportCancelled("cancelled")
        self.progress = f"{TITLE}: {message}"

    def run(self) -> None:
        try:
            self._update_progress("starting")
            self.report = self.job(self._update_progress)
        except bn_adapter.ExportCancelled:
            self.outcome = "cancelled"
            log_info(f"{TITLE}: export cancelled; no file was written")
            return
        except bn_adapter.NotExportable as exc:
            self.outcome = "not_exportable"
            self.error = exc.explanation
            log_warn(f"{TITLE}: {exc.explanation}")
            _message(exc.explanation + "\n\nNo file was written.", binaryninja.MessageBoxIcon.WarningIcon)
            return
        except (PdbExportError, OSError) as exc:
            self._fail(str(exc), f"export failed: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - never let the worker thread die silently
            self._fail(f"{type(exc).__name__}: {exc}", f"export failed unexpectedly: {type(exc).__name__}: {exc}")
            return
        self.outcome = "done"
        report = self.report
        log_info(f"{TITLE}: {report.summary()}")
        if report.type_scope is not None and report.type_scope.mode == bn_adapter.TYPES_UNCLASSIFIED:
            log_warn(f"{TITLE}: Binary Ninja did not tell the view's user types from its other types, so all "
                     f"{report.type_scope.view_types} named types were described")
        incomplete = report.incomplete_lines()
        if report.skipped or incomplete:
            log_warn(f"{TITLE}: described incompletely: "
                     + "; ".join(([f"{report.skipped} entries skipped"] if report.skipped else []) + incomplete))
        binaryninja.show_markdown_report(f"{TITLE}: {report.pdb_name}", report.markdown(), report.markdown())

    def _fail(self, error: str, text: str) -> None:
        self.outcome = "failed"
        self.error = error
        log_error(f"{TITLE}: {text}")
        _message(f"{text[0].upper()}{text[1:]}\n\nNo file was written or changed.", binaryninja.MessageBoxIcon.ErrorIcon)


def _path(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value).strip()
    return text or None


def export_pdb_command(bv: Any) -> ExportTask | None:
    """Ask for the output file and export the view's PDB in a background task."""
    identity = bn_adapter.view_identity(bv)
    if identity is None or identity.codeview is None:
        explanation = ("This view is not a PE image (or its headers could not be read), so no PDB can be matched "
                       "to it." if identity is None else
                       "The PE image has no CodeView (RSDS) debug record, so no debugger would load a PDB for it.")
        log_warn(f"{TITLE}: {explanation}")
        _message(explanation, binaryninja.MessageBoxIcon.WarningIcon)
        return None
    path = _path(binaryninja.get_save_filename_input("Export PDB", "*.pdb", bn_adapter.default_pdb_name(bv)))
    if path is None:
        return None
    options = load_options(bv)
    if bn_adapter.analysis_running(bv):
        log_warn(f"{TITLE}: analysis is still running; functions and names found later will be missing")
    task = ExportTask(lambda progress: bn_adapter.export_pdb(bv, path, options, progress=progress))
    task.start()
    return task


COMMANDS: tuple[tuple[str, str, Callable[[Any], Any]], ...] = (
    ("Export PDB...",
     "Write the view's function and data names, prototypes and types to a PDB matched to the PE image.",
     export_pdb_command),
)


def register() -> bool:
    """Register settings and commands once; later calls return False and do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _register_settings()
    for name, description, action in COMMANDS:
        PluginCommand.register(f"{TITLE}\\{name}", description, action, _is_valid)
    _REGISTERED = True
    return True
