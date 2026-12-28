"""plugin.py: registration, settings, the Export PDB command and its background task."""

from __future__ import annotations

import json
import os

import binaryninja as bn
import pytest
from pe_builder import GUID, build_image, build_pe

from pdb_export import bn_adapter, plugin
from pdb_export.core.errors import ExportError
from pdb_export.core.models import ExportLevel
from pdb_export.core.reader import read_pdb

BASE = 0x140000000


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True
    return plugin


def image_view(parent: bytes | None = None) -> bn.BinaryView:
    bv = bn.BinaryView(bytes(0x5000), BASE, arch=bn.Architecture["x86_64"], view_type="PE",
                       parent_data=build_image() if parent is None else parent, filename="/samples/app.exe")
    bv.add_function(BASE + 0x1000, "main", size=0x20, return_type=bn.Type.int(4, alt_name="int"),
                    params=[(bn.Type.int(4, alt_name="int"), "argc")])
    bv.define_user_data_var(BASE + 0x3000, bn.Type.int(4, alt_name="int"), "g_counter")
    return bv


def test_register_commands_and_settings(registered):
    names = [command.name for command in bn.PluginCommand.registered]
    assert names == [f"PDB Export\\{name}" for name, _, _ in plugin.COMMANDS] == ["PDB Export\\Export PDB..."]
    assert all(command.kind == "view" and command.description for command in bn.PluginCommand.registered)
    assert bn.Settings.groups == {"pdb_export": "PDB Export"}
    assert set(bn.Settings.schema) == {"pdb_export.scope", "pdb_export.includeData", "pdb_export.allTypes"}
    assert bn.Settings.rejected == []
    scope = bn.Settings.schema["pdb_export.scope"]
    assert scope["default"] == "types" and scope["enum"] == ["publics", "prototypes", "types"]
    assert len(scope["enumDescriptions"]) == 3
    all_types = bn.Settings.schema["pdb_export.allTypes"]
    assert all_types["type"] == "boolean" and all_types["default"] is False  # user types and what is referenced
    assert plugin.register() is False
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)


def test_register_is_idempotent_from_a_fresh_state(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True
    assert plugin._REGISTERED is True
    for _ in range(3):
        assert plugin.register() is False
    assert len(bn.PluginCommand.registered) == 1


def test_second_install_keeps_the_settings_quietly(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    assert not [text for level, text in bn.LOG if level == "warn"]


def test_failed_setting_registration_is_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    assert ("warn", "PDB Export: could not register setting pdb_export.scope") in bn.LOG


def test_load_options(registered):
    assert plugin.load_options() == bn_adapter.ExportOptions()
    assert plugin.load_options().all_types is False
    settings = bn.Settings()
    settings.set_string("pdb_export.scope", "publics")
    settings.set_bool("pdb_export.includeData", False)
    assert plugin.load_options() == bn_adapter.ExportOptions(ExportLevel.PUBLICS, False)
    settings.set_bool("pdb_export.allTypes", True)
    assert plugin.load_options() == bn_adapter.ExportOptions(ExportLevel.PUBLICS, False, True)
    settings.set_string("pdb_export.scope", "everything")
    assert plugin.load_options().level is ExportLevel.TYPES and plugin.load_options().all_types


def test_load_options_without_registered_settings():
    assert plugin.load_options() == bn_adapter.ExportOptions()


def test_is_valid():
    assert plugin._is_valid(bn.BinaryView(b"", arch=bn.Architecture["x86_64"])) is True
    assert plugin._is_valid(bn.BinaryView(b"")) is False
    assert plugin._is_valid(None) is False

    class Broken:
        @property
        def arch(self):
            raise RuntimeError("closed")

    assert plugin._is_valid(Broken()) is False


def test_export_command_writes_a_matched_pdb(registered, tmp_path):
    (command,) = bn.PluginCommand.registered
    target = tmp_path / "app.pdb"
    bn.queue_response("save_filename", str(target))
    view = image_view()
    assert command.is_valid(view)
    task = command.action(view)
    assert isinstance(task, plugin.ExportTask) and task.outcome == "done" and task.finished
    assert bn.PROMPTS == [("save_filename", "Export PDB")]
    pdb = read_pdb(target.read_bytes())
    assert pdb.info.guid == GUID and [item["name"] for item in pdb.functions()] == ["main"]
    assert [item["name"] for item in pdb.data()] == ["g_counter"]
    info = [text for level, text in bn.LOG if level == "info"]
    assert any(text.startswith("PDB Export: wrote ") for text in info)
    ((title, contents, plaintext),) = bn.REPORTS
    assert title == "PDB Export: app.pdb" and contents == plaintext and ".sympath+" in contents
    assert task.report is not None and task.report.stats.procedures == 1
    assert task.progress == "PDB Export: saving the file"


def test_export_command_uses_the_settings(registered, tmp_path):
    bn.Settings().set_string("pdb_export.scope", "publics")
    bn.Settings().set_bool("pdb_export.includeData", False)
    bn.queue_response("save_filename", (str(tmp_path / "app.pdb")).encode())
    task = plugin.export_pdb_command(image_view())
    assert task.report.level is ExportLevel.PUBLICS
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    assert [public.name for public in pdb.publics] == ["main"] and pdb.functions() == []


def system_types_view() -> bn.BinaryView:
    """``image_view()`` with a user type and two System Types, one of which the variable ``g_used`` has."""
    view = image_view()
    int_type = bn.Type.int(4, alt_name="int")

    def structure(name):
        return bn.Type.structure_type(f"struct {name}", 4, [bn.StructureMember(int_type, "x", 0)])

    view.define_type("platform:LIB_USED", "LIB_USED", structure("LIB_USED"))
    view.define_type("platform:LIB_UNUSED", "LIB_UNUSED", structure("LIB_UNUSED"))
    view.define_user_type("mine", structure("mine"))
    view.define_user_data_var(BASE + 0x3008, bn.Type.named_type_reference(
        "LIB_USED", 4, bn.NamedTypeReferenceClass.StructNamedTypeClass), "g_used")
    return view


def test_export_command_describes_all_types_only_when_asked(registered, tmp_path):
    view = system_types_view()
    bn.queue_response("save_filename", str(tmp_path / "app.pdb"))
    task = plugin.export_pdb_command(view)
    assert task.report.type_scope == bn_adapter.TypeScope("user", 3, 1, 1, 1)
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    assert pdb.layout("mine") is not None and pdb.layout("LIB_USED") is not None and pdb.layout("LIB_UNUSED") is None
    info = [text for level, text in bn.LOG if level == "info"]
    assert any("types: 1 user and 1 referenced of the view's 3, 1 left out" in text for text in info)
    assert "Export All Types" in bn.REPORTS[-1][1]
    bn.Settings().set_bool("pdb_export.allTypes", True)
    bn.queue_response("save_filename", str(tmp_path / "all.pdb"))
    task = plugin.export_pdb_command(view)
    assert task.report.type_scope == bn_adapter.TypeScope("all", 3)
    assert read_pdb((tmp_path / "all.pdb").read_bytes()).layout("LIB_UNUSED") is not None
    assert not [text for level, text in bn.LOG if level == "warn"]


def test_the_task_warns_when_the_view_cannot_tell_user_types_apart(registered, tmp_path, monkeypatch):
    def unknown(self):
        raise RuntimeError("closed")

    monkeypatch.setattr(bn.BinaryView, "user_type_container", property(unknown))
    monkeypatch.setattr(bn.BinaryView, "is_type_auto_defined", lambda self, name: unknown(self))
    view = system_types_view()
    bn.queue_response("save_filename", str(tmp_path / "app.pdb"))
    task = plugin.export_pdb_command(view)
    assert task.outcome == "done" and task.report.type_scope == bn_adapter.TypeScope("unclassified", 3)
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert warnings == ["PDB Export: Binary Ninja did not tell the view's user types from its other types, so all 3 "
                        "named types were described"]
    assert read_pdb((tmp_path / "app.pdb").read_bytes()).layout("LIB_UNUSED") is not None  # nothing was dropped


def test_export_command_warns_about_running_analysis(registered, tmp_path):
    view = image_view()
    view.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState)
    bn.queue_response("save_filename", str(tmp_path / "app.pdb"))
    plugin.export_pdb_command(view)
    assert any("analysis is still running" in text for level, text in bn.LOG if level == "warn")


def test_export_command_without_a_matchable_image():
    assert plugin.export_pdb_command(image_view(build_pe(signature=b"NB10"))) is None
    assert plugin.export_pdb_command(image_view(b"\x7fELF" + bytes(100))) is None
    view = bn.BinaryView(b"", arch=bn.Architecture["x86_64"])
    assert plugin.export_pdb_command(view) is None
    texts = [text for _, text, _ in bn.MESSAGES]
    assert "no CodeView (RSDS) debug record" in texts[0] and "not a PE image" in texts[1] and len(texts) == 3
    assert bn.PROMPTS == []


def test_export_command_cancelled_at_the_file_prompt():
    bn.queue_response("save_filename", "   ")
    assert plugin.export_pdb_command(image_view()) is None
    assert plugin.export_pdb_command(image_view()) is None  # no answer queued: the dialog was cancelled
    assert bn.BackgroundTaskThread.started == []


def run(job) -> plugin.ExportTask:
    task = plugin.ExportTask(job)
    task.start()
    return task


def test_task_outcomes(tmp_path):
    def cancelled(progress):
        raise bn_adapter.ExportCancelled("stop")

    task = run(cancelled)
    assert task.outcome == "cancelled" and ("info", "PDB Export: export cancelled; no file was written") in bn.LOG

    def not_exportable(progress):
        raise bn_adapter.NotExportable("nothing to match")

    task = run(not_exportable)
    assert task.outcome == "not_exportable" and task.error == "nothing to match"
    assert bn.MESSAGES[-1][1] == "nothing to match\n\nNo file was written."

    def invalid(progress):
        raise ExportError("bad model")

    task = run(invalid)
    assert task.outcome == "failed" and task.error == "bad model"
    assert bn.MESSAGES[-1][1].startswith("Export failed: bad model")

    def disk_full(progress):
        raise OSError("disk full")

    assert run(disk_full).outcome == "failed"

    def bug(progress):
        raise KeyError("oops")

    task = run(bug)
    assert task.outcome == "failed" and task.error == "KeyError: 'oops'"
    assert any("unexpectedly" in text for level, text in bn.LOG if level == "error")


def test_task_cancelled_before_it_runs():
    task = plugin.ExportTask(lambda progress: pytest.fail("the job must not run"))
    task.cancel()
    task.start()
    assert task.outcome == "cancelled"


def test_task_logs_what_was_left_out(tmp_path):
    view = image_view()
    view.add_function(BASE - 0x10, "under", size=4)
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE, "__dos_header"))
    path = str(tmp_path / "app.pdb")
    task = run(lambda progress: bn_adapter.export_pdb(view, path, progress=progress))
    assert task.outcome == "done"
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert len(warnings) == 1 and "1 entries skipped" in warnings[0] and "PE headers" in warnings[0]
    assert os.path.isfile(path)


def test_path_helper():
    assert plugin._path(None) is None and plugin._path("  ") is None
    assert plugin._path(b" C:/x.pdb ") == "C:/x.pdb" and plugin._path("/tmp/a.pdb") == "/tmp/a.pdb"


def test_settings_json_is_valid():
    for key, properties in plugin.SETTINGS:
        assert json.loads(json.dumps(properties)) == properties
        assert key.startswith("pdb_export.")
