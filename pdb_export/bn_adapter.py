"""Binary Ninja glue: collect what the PDB writer needs from a BinaryView and write the PDB.

Everything that touches the Binary Ninja API lives here (and in
``plugin.py``); the formats are handled by the pure-Python ``core`` package,
which gets plain data classes.  The PE image's identity (CodeView GUID, age,
PDB name), image base and section headers are read from the view's raw
parent view, so the PDB matches the file on disk even when the analysis
was rebased.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from typing import Any, Callable

from binaryninja import (
    AnalysisState,
    NamedTypeReferenceClass,
    StructureVariant,
    SymbolBinding,
    SymbolType,
    TypeClass,
)

from .core.errors import ExportError, ParseError, PdbExportError
from .core.identity import PeIdentity, PeImage, read_pe_identity, read_pe_image
from .core.models import (
    BASIC_KINDS,
    MAX_MEMBERS,
    MAX_NAME_BYTES,
    MAX_PARAMETERS,
    MAX_SYMBOLS,
    MAX_TYPES,
    DataSymbol,
    Enumerator,
    ExportLevel,
    Function,
    Member,
    PdbModel,
    Section,
    TypeInfo,
    TypeKind,
    validate_name,
)
from .core.writer import DEBUGGER_NAME_LIMIT, WriteStats, write_pdb

__all__ = [
    "Collection",
    "ExportCancelled",
    "ExportOptions",
    "ExportReport",
    "NotExportable",
    "TYPES_ALL",
    "TYPES_UNCLASSIFIED",
    "TYPES_USER",
    "TypeScope",
    "analysis_running",
    "bitfield_location",
    "collect",
    "convert_type",
    "default_pdb_name",
    "export_pdb",
    "image_base",
    "view_identity",
    "view_image",
    "write_file_atomic",
]

Progress = Callable[[str], None]
_FAIL = object()
_PROGRESS_EVERY = 256
_MAX_DETAILS = 20
#: Deepest nesting of one type the converter follows.
_MAX_TYPE_DEPTH = 64
#: Most conversion steps for one top-level type.
_MAX_TYPE_STEPS = 100_000
_ANONYMOUS_NAME = "<unnamed-tag>"
_EXTERNAL_SYMBOL_TYPES = frozenset({SymbolType.ExternalSymbol, SymbolType.ImportedDataSymbol})
_CV_RE = re.compile(r"^(?:(?:const|volatile)\s+)+|(?:\s+(?:const|volatile))+$")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]()<>#!|~{}])")
#: Characters a PDB file name keeps; others become ``_``.
_UNSAFE_FILE_CHARS = re.compile(r"[^A-Za-z0-9._ -]")
_STRUCT_KINDS = {StructureVariant.StructStructureType: TypeKind.STRUCT,
                 StructureVariant.UnionStructureType: TypeKind.UNION,
                 StructureVariant.ClassStructureType: TypeKind.CLASS}
_NTR_KINDS = {NamedTypeReferenceClass.StructNamedTypeClass: TypeKind.STRUCT,
              NamedTypeReferenceClass.UnionNamedTypeClass: TypeKind.UNION,
              NamedTypeReferenceClass.ClassNamedTypeClass: TypeKind.CLASS,
              NamedTypeReferenceClass.EnumNamedTypeClass: TypeKind.ENUM}
_KEYWORDS = {TypeKind.STRUCT: "struct", TypeKind.CLASS: "class", TypeKind.UNION: "union", TypeKind.ENUM: "enum"}
_CALLING_CONVENTIONS = ("stdcall", "fastcall", "thiscall", "vectorcall", "cdecl")
#: :attr:`TypeScope.mode`: the user types and what the exported symbols refer to; every type (the
#: ``all_types`` option); every type because the view could not tell its user types from the others.
TYPES_USER = "user"
TYPES_ALL = "all"
TYPES_UNCLASSIFIED = "unclassified"


class ExportCancelled(PdbExportError):
    """The user cancelled the export."""


class NotExportable(ExportError):
    """The view cannot get a matched PDB; ``explanation`` says why (nothing was written)."""

    def __init__(self, explanation: str) -> None:
        super().__init__(explanation)
        self.explanation = explanation


@dataclass(frozen=True)
class ExportOptions:
    """What to export: the :class:`~.core.models.ExportLevel`, data variables or not, and which named types.

    With ``all_types`` the ``types`` level describes every named type of the
    view; by default it describes the view's user types and every type the
    exported functions, variables and user types refer to (see
    :class:`TypeScope`).
    """

    level: ExportLevel = ExportLevel.TYPES
    include_data: bool = True
    all_types: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.level, ExportLevel):
            raise ExportError(f"unknown export level {self.level!r}")
        if not isinstance(self.include_data, bool):
            raise ExportError("include_data must be a bool")
        if not isinstance(self.all_types, bool):
            raise ExportError("all_types must be a bool")


@dataclass(frozen=True)
class TypeScope:
    """Which of the view's named types the ``types`` level described, counted for the report.

    ``mode`` is :data:`TYPES_USER` (the default: the view's ``user_types``,
    plus ``referenced`` other types because an exported function or
    variable, or a user type, refers to them; the ``left_out`` other types
    are not described), :data:`TYPES_ALL` (every one of the ``view_types``,
    as the ``all_types`` option asks) or :data:`TYPES_UNCLASSIFIED` (every
    one, because the view could not tell its user types from the others).
    Whatever the mode, every type an exported symbol refers to is described.
    """

    mode: str
    view_types: int = 0
    user_types: int = 0
    referenced: int = 0
    left_out: int = 0


@dataclass(frozen=True)
class Collection:
    """The model collected from one view, with what could not be described."""

    model: PdbModel
    image: PeImage
    skipped: int = 0
    skipped_details: tuple[str, ...] = ()
    #: ``(reason, count)`` for details a format or work limit left out or described incompletely.
    incomplete: tuple[tuple[str, int], ...] = ()
    analysis_running: bool = False
    #: Which named types of the view were described (``None`` below the ``types`` level).
    type_scope: TypeScope | None = None


# -- small helpers ----------------------------------------------------------------------------------------


def _safe(getter: Callable[[], Any], default: Any = None) -> Any:
    """Call a Binary Ninja accessor, mapping any API failure to ``default``."""
    try:
        return getter()
    except Exception:  # noqa: BLE001 - the API may raise anything for odd or closed views
        return default


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _flag(value: Any, default: bool) -> bool:
    if value is None:
        return default
    try:
        return bool(value)
    except Exception:  # noqa: BLE001
        return default


def _text(value: Any) -> str | None:
    """A usable name: a string without NUL and without surrounding blanks; ``None`` when nothing is left.

    The text is never shortened: type names are type keys, and two names
    that differ only past a cut would merge two different types.
    """
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return None
    text = value.replace("\x00", "").strip()
    text = text.encode("utf-8", "replace").decode("utf-8")
    return text or None


def _label(value: Any) -> str | None:
    """A symbol, member, parameter or enumerator name: :func:`_text` cut to :data:`MAX_NAME_BYTES` UTF-8 bytes.

    Such a name is no type key, and the writer cuts it further (to what a
    record holds) and counts the cut.
    """
    text = _text(value)
    if text is None:
        return None
    raw = text.encode("utf-8")
    if len(raw) <= MAX_NAME_BYTES:
        return text
    return raw[:MAX_NAME_BYTES].decode("utf-8", "ignore") or None


def image_base(bv: Any) -> int:
    """The view's image base (``image_base``, falling back to ``start``)."""
    for name in ("image_base", "start"):
        value = _int(_safe(lambda name=name: getattr(bv, name)))
        if value is not None and value >= 0:
            return value
    return 0


def analysis_running(bv: Any) -> bool:
    """True while Binary Ninja's auto-analysis of ``bv`` is in one of its active phases."""
    state = _safe(lambda: bv.analysis_progress.state)
    return state is not None and state in (AnalysisState.DiscoveryState, AnalysisState.DisassembleState,
                                           AnalysisState.AnalyzeState, AnalysisState.ExtendedAnalyzeState)


def _raw_reader(bv: Any) -> tuple[Callable[[int, int], bytes], int | None] | None:
    parent = _safe(lambda: bv.parent_view)
    if parent is None:
        return None
    size = _int(_safe(lambda: parent.length))

    def read(offset: int, length: int) -> bytes:
        return parent.read(offset, length)

    return read, size if size is not None and size >= 0 else None


def view_identity(bv: Any) -> PeIdentity | None:
    """The PE identity (machine, CodeView GUID, age and PDB path) read from the view's raw parent view.

    ``None`` when the view has no raw parent, is not a PE image, or its headers are malformed.
    """
    source = _raw_reader(bv)
    if source is None:
        return None
    try:
        return read_pe_identity(*source)
    except ParseError:
        return None


def view_image(bv: Any) -> PeImage | None:
    """The PE image (identity, image base, section headers) read from the raw parent view, or ``None``."""
    source = _raw_reader(bv)
    if source is None:
        return None
    try:
        return read_pe_image(*source)
    except ParseError:
        return None


def default_pdb_name(bv: Any) -> str:
    """The file name the debugger will look for: the CodeView record's PDB name, else ``<image>.pdb``."""
    identity = view_identity(bv)
    if identity is not None and identity.codeview is not None and identity.codeview.pdb_name:
        name = _UNSAFE_FILE_CHARS.sub("_", identity.codeview.pdb_name).strip()
        if name:
            return name
    file_name = _text(_safe(lambda: bv.file.original_filename)) or _text(_safe(lambda: bv.file.filename)) or ""
    stem = re.split(r"[\\/]", file_name)[-1]
    if stem.lower().endswith(".bndb"):
        stem = stem[:-5]
    stem = _UNSAFE_FILE_CHARS.sub("_", stem.rsplit(".", 1)[0] if "." in stem else stem).strip()
    return (stem or "image") + ".pdb"


def bitfield_location(byte_offset: int, bit_position: int, unit_size: int,
                      bit_width: int = 0) -> tuple[int, int] | None:
    """CodeView's ``(storage unit offset, bit position in the unit)`` of a bit-field, or ``None``.

    Binary Ninja gives a bit-field's first byte and the bit inside it; a PDB
    gives the offset of the storage unit (of the declared type's size) and the
    bit position inside the unit.  The unit is aligned to its size, as MSVC
    lays bit-fields out, unless the field's ``bit_width`` bits would run past
    that unit (a packed layout): then the unit starts at the field's first
    byte.  ``None`` when the field fits in no unit of the declared size.
    """
    size = max(unit_size, 1)
    unit_bits = size * 8
    total = byte_offset * 8 + bit_position
    unit = total // unit_bits
    position = total - unit * unit_bits
    if position + bit_width <= unit_bits:
        return unit * size, position
    first_byte = total // 8
    position = total - first_byte * 8
    if position + bit_width <= unit_bits:
        return first_byte, position
    return None


# -- types ------------------------------------------------------------------------------------------------


class _TypeConverter:
    """Turns Binary Ninja types into the core's type graph (``registry``, keyed by type key).

    ``key()`` returns the registered key, ``None`` for ``void`` or ``_FAIL``
    for a type that cannot be described.  A named structure, class or union
    that another type refers to is only named there: its definition is
    converted afterwards by :meth:`drain`, from depth 0 with a fresh work
    budget, so a chain of structures linked by pointers never uses up the
    depth or work budget of the type that reaches it, and a definition is
    never registered with members a budget cut off.

    Nothing is dropped silently.  A part of a type (member, parameter,
    return type, pointer target) that cannot be described but has a known
    size becomes raw bytes of that size (``placeholders``); what has no
    known size is left out or written as no type or ``void`` (``lost``).
    ``cuts`` counts top-level conversions a depth or work limit cut short and
    ``refused`` types the full type table turned away.

    One key never names two different types (:meth:`register`).  The one
    exception is a typedef that Binary Ninja spells like one of its own
    basic types (``typedef int int32_t`` beside the ``int32_t`` it prints for
    a 4-byte signed integer): when the typedef names a basic type of the
    same size and signedness, the two are the same type and the key keeps
    the typedef, whichever of them was converted first.
    """

    def __init__(self, bv: Any, pointer_size: int) -> None:
        self.bv = bv
        self.pointer_size = pointer_size
        self.registry: dict[str, TypeInfo] = {}
        self.in_progress: set[str] = set()
        self.anonymous: dict[TypeInfo, str] = {}
        #: Named structures, classes and unions referred to but not defined yet (key: Binary Ninja type).
        self.pending: dict[str, Any] = {}
        #: Keys :meth:`drain` has already tried to define.
        self.attempted: set[str] = set()
        self.cuts = 0
        self.refused = 0
        self.placeholders = 0
        self.lost = 0
        self.steps = 0
        self.cut_noted = False

    # -- registry ---------------------------------------------------------------------------------------

    def register(self, info: TypeInfo) -> Any:
        known = self.registry.get(info.key)
        if known is not None:
            # The same key for a different type is refused, never merged into the type registered first.
            return info.key if known == info or self.spelled_alike(known, info) else _FAIL
        if len(self.registry) >= MAX_TYPES:
            self.refused += 1
            return _FAIL
        self.registry[info.key] = info
        return info.key

    def spelled_alike(self, known: TypeInfo, info: TypeInfo) -> bool:
        """Whether ``info`` is the type ``known`` registered under the same key: a typedef and a basic type.

        They are the same type when the typedef names (through typedefs
        registered so far) a basic type of the same size and signedness.  The
        key then keeps the typedef, so its name gets a typedef record: a
        typedef registered after the basic type replaces it, unless the
        typedef names that very basic type through another typedef (which
        would make the typedef refer to itself).
        """
        if (known.kind is TypeKind.TYPEDEF) == (info.kind is TypeKind.TYPEDEF):
            return False
        typedef, basic = (known, info) if known.kind is TypeKind.TYPEDEF else (info, known)
        if basic.kind not in BASIC_KINDS:
            return False
        named = self.basic_named_by(typedef)
        if named is None or _basic_signature(named) != _basic_signature(basic):
            return False
        if typedef is info and named is not basic:
            self.registry[info.key] = info
        return True

    def basic_named_by(self, typedef: TypeInfo) -> TypeInfo | None:
        """The registered basic type a typedef names through a chain of registered typedefs, or ``None``."""
        current: TypeInfo | None = typedef
        for _ in range(_MAX_TYPE_DEPTH):
            if current is None or current.kind is not TypeKind.TYPEDEF:
                break
            current = self.registry.get(current.target or "")
        return current if current is not None and current.kind in BASIC_KINDS else None

    def make(self, key: str, kind: TypeKind, *args: Any, **kwargs: Any) -> Any:
        if kind in _DERIVED_KINDS:
            key = _bounded_key(key)
        try:
            return self.register(TypeInfo(key, kind, *args, **kwargs))
        except ExportError:
            return _FAIL

    def raw_bytes(self, width: int | None) -> Any:
        """``unsigned char[width]`` for something that cannot be described (counted); ``_FAIL`` without a size."""
        if width is None or width <= 0:
            return _FAIL
        byte = self.make("unsigned char", TypeKind.UNSIGNED, 1, "unsigned char")
        if byte is _FAIL:
            return _FAIL
        result = self.make(f"unsigned char[{width}]", TypeKind.ARRAY, width, target=byte, count=width)
        if result is not _FAIL:
            self.placeholders += 1
        return result

    def cut(self) -> None:
        """Note that a depth or work limit cut the current top-level conversion short (once per conversion)."""
        if not self.cut_noted:
            self.cut_noted = True
            self.cuts += 1

    # -- top level --------------------------------------------------------------------------------------

    def begin(self) -> None:
        self.steps = 0
        self.cut_noted = False

    def convert(self, bn_type: Any, *, fallback: bool = False) -> str | None:
        """Convert one top-level type with a fresh work budget; ``None`` for void or what cannot be described.

        With ``fallback`` a type that cannot be described but has a known
        size becomes raw bytes of that size.  A type that ends up as no
        type is counted in ``lost``.
        """
        self.begin()
        result = self.part(bn_type, 0) if fallback else self.key(bn_type, 0)
        if result is _FAIL:
            self.lost += 1
        self.drain()
        return result if isinstance(result, str) else None

    def named_type(self, name: Any, bn_type: Any) -> Any:
        """Register a type the view defines by name (structure, union, enumeration or typedef)."""
        self.begin()
        result = self._named_type(name, bn_type)
        if result is _FAIL:
            self.lost += 1
        self.drain()
        return result

    def _named_type(self, name: Any, bn_type: Any) -> Any:
        text = _text(_safe(lambda: str(name)))
        if text is None or bn_type is None:
            return _FAIL
        type_class = _safe(lambda: bn_type.type_class)
        registered = self.registered(bn_type)
        if type_class == TypeClass.StructureTypeClass and registered == text:
            return self.structure(bn_type, None, 0)
        if type_class == TypeClass.EnumerationTypeClass and registered == text:
            return self.enumeration(bn_type, None)
        if self.converted_name(text) or text in self.in_progress:
            return text
        self.in_progress.add(text)
        try:
            target = self.key(bn_type, 1)
        finally:
            self.in_progress.discard(text)
        if target is _FAIL:
            return _FAIL
        if target is None:
            # A name for void: Binary Ninja keeps some types it cannot describe (and Windows' MENUTEMPLATEW) that way.
            target = self.make("void", TypeKind.VOID, 0, "void")
            if target is _FAIL:
                return _FAIL
        if target == text:
            return text
        return self.make(text, TypeKind.TYPEDEF, name=text, target=target)

    def describes(self, name: Any, bn_type: Any) -> bool:
        """Whether what was converted so far describes the type the view calls ``name`` (not as a basic type).

        The view's structure, union or enumeration ``name`` is described by
        its definition (or, when that could not be registered, its
        declaration); any other named type by the typedef of that name.
        """
        text = _text(_safe(lambda: str(name)))
        if text is None or bn_type is None:
            return False
        if self.registered(bn_type) == text:
            type_class = _safe(lambda: bn_type.type_class)
            if type_class == TypeClass.StructureTypeClass:
                text = f"{_KEYWORDS[_STRUCT_KINDS.get(_safe(lambda: bn_type.type), TypeKind.STRUCT)]} {text}"
            elif type_class == TypeClass.EnumerationTypeClass:
                text = f"enum {text}"
        known = self.registry.get(text)
        return known is not None and known.kind not in BASIC_KINDS

    def converted_name(self, name: str) -> bool:
        """Whether ``name`` is registered as anything but a basic type, so its typedef needs no conversion.

        A basic type Binary Ninja spells like the name (``int32_t``) does not
        count: the view's typedef of that name is still converted, and is kept
        under the key when it names the same basic type (:meth:`spelled_alike`).
        """
        known = self.registry.get(name)
        return known is not None and known.kind not in BASIC_KINDS

    def drain(self) -> None:
        """Define every named structure, class and union referred to so far, each from depth 0.

        A definition that cannot be registered is replaced by a declaration
        (what pointers to it need) and counted in ``lost``.  Every key is
        tried once, so the loop ends.
        """
        while self.pending:
            key = next(iter(self.pending))
            bn_type = self.pending.pop(key)
            self.attempted.add(key)
            self.steps = 0
            if self.structure(bn_type, key, 0) is _FAIL:
                self.lost += 1
                kind = _STRUCT_KINDS.get(_safe(lambda bn_type=bn_type: bn_type.type), TypeKind.STRUCT)
                self.make(key, kind, 0, key.split(" ", 1)[1], declaration=True)

    def defer(self, key: str, bn_type: Any) -> Any:
        """Name a structure, class or union now and define it later (:meth:`drain`)."""
        if key in self.registry or key in self.in_progress or key in self.pending:
            return key
        if key in self.attempted:
            return _FAIL  # neither its definition nor a declaration could be registered
        try:
            validate_name(key, "type key")
        except ExportError:
            return _FAIL
        self.pending[key] = bn_type
        return key

    # -- one type ---------------------------------------------------------------------------------------

    def key(self, bn_type: Any, depth: int) -> Any:
        if bn_type is None:
            return _FAIL
        self.steps += 1
        if depth > _MAX_TYPE_DEPTH or self.steps > _MAX_TYPE_STEPS:
            self.cut()
            return _FAIL
        type_class = _safe(lambda: bn_type.type_class)
        if type_class is None:
            return _FAIL
        if type_class == TypeClass.VoidTypeClass:
            base: Any = None
        else:
            base = self.unqualified(bn_type, type_class, depth)
            if base is _FAIL:
                return _FAIL
        const = _flag(_safe(lambda: bn_type.const), False)
        volatile = _flag(_safe(lambda: bn_type.volatile), False)
        if const or volatile:
            if base is None:
                base = self.make("void", TypeKind.VOID, 0, "void")
                if base is _FAIL:
                    return _FAIL
            words = " ".join(word for word, present in (("const", const), ("volatile", volatile)) if present)
            return self.make(f"{base} {words}", TypeKind.MODIFIER, target=base, const=const, volatile=volatile)
        return base

    def part(self, bn_type: Any, depth: int) -> Any:
        """:meth:`key` for a part of another type: what cannot be described becomes raw bytes of its size."""
        result = self.key(bn_type, depth)
        if result is not _FAIL:
            return result
        return self.raw_bytes(_int(_safe(lambda: bn_type.width)) if bn_type is not None else None)

    def unqualified(self, bn_type: Any, type_class: Any, depth: int) -> Any:
        width = _int(_safe(lambda: bn_type.width))
        if type_class in (TypeClass.IntegerTypeClass, TypeClass.BoolTypeClass, TypeClass.FloatTypeClass,
                          TypeClass.WideCharTypeClass):
            name = _text(_CV_RE.sub("", str(_safe(lambda: str(bn_type), "") or "")))
            if name is None or width is None or not 1 <= width <= 16:
                return _FAIL
            if type_class == TypeClass.IntegerTypeClass:
                signed = _flag(_safe(lambda: bn_type.signed), False)
                kind = TypeKind.CHAR if width == 1 and name == "char" else (
                    TypeKind.SIGNED if signed else TypeKind.UNSIGNED)
            else:
                kind = {TypeClass.BoolTypeClass: TypeKind.BOOL, TypeClass.FloatTypeClass: TypeKind.FLOAT,
                        TypeClass.WideCharTypeClass: TypeKind.WCHAR}[type_class]
            return self.make(name, kind, width, name)
        if type_class == TypeClass.PointerTypeClass:
            target = self.part(_safe(lambda: bn_type.target), depth + 1)
            if target is _FAIL:
                self.lost += 1  # the target has no size either: described as void
                target = None
            size = width if width is not None and width in (4, 8) else self.pointer_size
            key = f"{target or 'void'}*" + ("" if size == self.pointer_size else f" __ptr{size * 8}")
            return self.make(key, TypeKind.POINTER, size, target=target)
        if type_class == TypeClass.ArrayTypeClass:
            element = self.key(_safe(lambda: bn_type.element_type), depth + 1)
            count = _int(_safe(lambda: bn_type.count))
            if not isinstance(element, str) or count is None or count < 0:
                return _FAIL
            size = width if width is not None and width >= 0 else 0
            return self.make(f"{element}[{count}]", TypeKind.ARRAY, size, target=element, count=count)
        if type_class == TypeClass.FunctionTypeClass:
            return self.function(bn_type, depth)
        if type_class == TypeClass.StructureTypeClass:
            return self.structure(bn_type, None, depth)
        if type_class == TypeClass.EnumerationTypeClass:
            return self.enumeration(bn_type, None)
        if type_class == TypeClass.NamedTypeReferenceClass:
            return self.reference(bn_type, depth)
        return _FAIL

    def function(self, bn_type: Any, depth: int) -> Any:
        parameters = _safe(lambda: list(bn_type.parameters), None) or []
        if len(parameters) > MAX_PARAMETERS:
            return _FAIL
        returns = self.part(_safe(lambda: bn_type.return_value), depth + 1)
        if returns is _FAIL:
            return _FAIL
        params = []
        for parameter in parameters:
            key = self.part(_safe(lambda parameter=parameter: parameter.type), depth + 1)
            if key is None:
                key = self.make("void", TypeKind.VOID, 0, "void")
            if key is _FAIL:
                return _FAIL
            params.append(key)
        variadic = _flag(_safe(lambda: bn_type.has_variable_arguments), False)
        convention = calling_convention_name(_safe(lambda: bn_type.calling_convention))
        text = ", ".join(params + (["..."] if variadic else []))
        key = f"{returns or 'void'}({text})" + (f" __{convention}" if convention else "")
        return self.make(key, TypeKind.FUNCTION, target=returns, params=tuple(params), variadic=variadic,
                         calling_convention=convention)

    def registered(self, bn_type: Any) -> str | None:
        reference = _safe(lambda: bn_type.registered_name)
        return _text(_safe(lambda: str(reference.name))) if reference is not None else None

    def anonymous_key(self, kind: TypeKind, **fields: Any) -> Any:
        """Register an unnamed aggregate; identical ones share one key (``struct <unnamed-tag> #N``)."""
        try:
            probe = TypeInfo("probe", kind, name=_ANONYMOUS_NAME, anonymous=True, **fields)
        except ExportError:
            return _FAIL
        known = self.anonymous.get(probe)
        if known is not None:
            return known
        key = f"{_KEYWORDS[kind]} {_ANONYMOUS_NAME} #{len(self.anonymous) + 1}"
        result = self.make(key, kind, name=_ANONYMOUS_NAME, anonymous=True, **fields)
        if result is not _FAIL:
            self.anonymous[probe] = key
        return result

    def structure(self, bn_type: Any, key: str | None, depth: int) -> Any:
        kind = _STRUCT_KINDS.get(_safe(lambda: bn_type.type), TypeKind.STRUCT)
        name = self.registered(bn_type)
        if key is None and name:
            key = f"{_KEYWORDS[kind]} {name}"
            if depth > 0:
                return self.defer(key, bn_type)
        if key is not None and (key in self.registry or key in self.in_progress):
            return key
        width = _int(_safe(lambda: bn_type.width))
        size = width if width is not None and width >= 0 else 0
        if key is not None:
            self.in_progress.add(key)
        try:
            members = self.members(bn_type, depth)
            packed = _flag(_safe(lambda: bn_type.packed), False)
            if key is None:
                return self.anonymous_key(kind, size=size, members=tuple(members), packed=packed)
            return self.make(key, kind, size, key.split(" ", 1)[1], members=tuple(members), packed=packed)
        finally:
            if key is not None:
                self.in_progress.discard(key)

    def members(self, bn_type: Any, depth: int) -> list[Member]:
        members: list[Member] = []
        for base in _safe(lambda: list(bn_type.base_structures), None) or []:
            if len(members) >= MAX_MEMBERS:
                self.cut()
                break
            member_type = self.key(_safe(lambda base=base: base.type), depth + 1)
            offset = _int(_safe(lambda base=base: base.offset))
            try:
                if not isinstance(member_type, str) or offset is None:
                    raise ExportError("the base class cannot be described")
                members.append(Member(None, offset, member_type, base_class=True))
            except ExportError:
                self.lost += 1
        for item in _safe(lambda: list(bn_type.members), None) or []:
            if len(members) >= MAX_MEMBERS:
                self.cut()
                break
            member = self.member(item, depth)
            if member is None:
                self.lost += 1
            else:
                members.append(member)
        return members

    def member(self, item: Any, depth: int) -> Member | None:
        """One structure member; one whose type cannot be described becomes the raw bytes it covers."""
        offset = _int(_safe(lambda: item.offset))
        if offset is None or offset < 0:
            return None
        item_type = _safe(lambda: item.type)
        name = _label(_safe(lambda: item.name)) or f"field_{offset:x}"
        bit_width = _int(_safe(lambda: item.bit_width)) or 0
        member_type = self.key(item_type, depth + 1)
        width = _int(_safe(lambda: item_type.width)) if item_type is not None else None
        try:
            if 0 < bit_width < 256:
                bit_position = _int(_safe(lambda: item.bit_position)) or 0
                location = (bitfield_location(offset, bit_position, width or 4, bit_width)
                            if isinstance(member_type, str) else None)
                if location is not None and location[1] < 256:
                    return Member(name, location[0], member_type, bit_width, location[1])
                # A bit-field that fits no unit of its type (or whose type cannot be described): its bytes.
                first_bit = offset * 8 + bit_position
                offset = first_bit // 8
                member_type = self.raw_bytes(-(-(first_bit + bit_width) // 8) - offset)
            elif not isinstance(member_type, str):
                member_type = self.raw_bytes(width)
            if not isinstance(member_type, str):
                return None
            return Member(name, offset, member_type)
        except ExportError:
            return None

    def enumeration(self, bn_type: Any, key: str | None) -> Any:
        name = self.registered(bn_type)
        if key is None and name:
            key = f"enum {name}"
        if key is not None and key in self.registry:
            return key
        width = _int(_safe(lambda: bn_type.width))
        if width is None or width not in (1, 2, 4, 8):
            width = 4
        signed = _flag(_safe(lambda: bn_type.signed), False)
        underlying_name = f"{'' if signed else 'u'}int{width * 8}_t"
        underlying = self.make(underlying_name, TypeKind.SIGNED if signed else TypeKind.UNSIGNED, width,
                               underlying_name)
        enumerators = []
        following = 0
        for item in _safe(lambda: list(bn_type.members), None) or []:
            if len(enumerators) >= MAX_MEMBERS:
                self.cut()
                break
            value = _int(_safe(lambda item=item: item.value))
            value = following if value is None else value
            following = value + 1
            try:
                enumerators.append(Enumerator(_label(_safe(lambda item=item: item.name)), value))
            except ExportError:
                self.lost += 1
        target = underlying if isinstance(underlying, str) else None
        if key is None:
            return self.anonymous_key(TypeKind.ENUM, size=width, target=target, enumerators=tuple(enumerators))
        return self.make(key, TypeKind.ENUM, width, key[5:], target=target, enumerators=tuple(enumerators))

    def reference(self, bn_type: Any, depth: int) -> Any:
        name = _text(_safe(lambda: str(bn_type.name)))
        if name is None:
            return _FAIL
        kind = _NTR_KINDS.get(_safe(lambda: bn_type.named_type_class))
        resolved = _safe(lambda: self.bv.get_type_by_name(bn_type.name))
        if resolved is None:
            resolved = _safe(lambda: bn_type.target(self.bv))
        resolved_class = _safe(lambda: resolved.type_class) if resolved is not None else None
        if kind is not None:
            key = f"{_KEYWORDS[kind]} {name}"
            if key in self.registry or key in self.in_progress or key in self.pending:
                return key
            if kind is TypeKind.ENUM and resolved_class == TypeClass.EnumerationTypeClass:
                return self.enumeration(resolved, key)
            if kind is not TypeKind.ENUM and resolved_class == TypeClass.StructureTypeClass:
                return self.defer(key, resolved)
            if kind is TypeKind.ENUM:
                size = _int(_safe(lambda: bn_type.width))
                return self.make(key, kind, size if size in (1, 2, 4, 8) else 4, name, declaration=True)
            return self.make(key, kind, 0, name, declaration=True)
        if self.converted_name(name):
            return name
        if name in self.in_progress or resolved is None:
            # A typedef that refers to itself, or to a type the view does not define (even when a basic type is
            # spelled like it: its size and meaning are unknown).
            return _FAIL
        self.in_progress.add(name)
        try:
            target = self.key(resolved, depth + 1)
        finally:
            self.in_progress.discard(name)
        if target is _FAIL:
            return _FAIL
        if target == name:
            return name
        if target is None:
            target = self.make("void", TypeKind.VOID, 0, "void")
            if target is _FAIL:
                return _FAIL
        return self.make(name, TypeKind.TYPEDEF, name=name, target=target)


_DERIVED_KINDS = frozenset({TypeKind.POINTER, TypeKind.MODIFIER, TypeKind.ARRAY, TypeKind.FUNCTION})


def _basic_signature(info: TypeInfo) -> tuple[str, int, bool]:
    """What tells two basic types apart when a typedef and a basic type share a key.

    Floating-point types differ by size; integers, characters, booleans and
    wide characters by size and signedness (``char`` is signed, as MSVC
    compiles it; booleans and wide characters are unsigned).
    """
    if info.kind is TypeKind.FLOAT:
        return "float", info.size, True
    if info.kind is TypeKind.VOID:
        return "void", 0, False
    return "integer", info.size, info.kind in (TypeKind.SIGNED, TypeKind.CHAR)


def _bounded_key(key: str) -> str:
    """A derived type's key, shortened with a digest when it is longer than :data:`MAX_NAME_BYTES`.

    Keys of pointers, modifiers, arrays and function types only identify a
    type (the PDB never shows them), so a digest keeps two long keys apart.
    """
    raw = key.encode("utf-8", "replace")
    if len(raw) <= MAX_NAME_BYTES:
        return key
    return raw[:1024].decode("utf-8", "ignore") + "...#" + hashlib.sha256(raw).hexdigest()


def calling_convention_name(convention: Any) -> str | None:
    """The model's name of a Binary Ninja calling convention (``None`` for the platform default)."""
    name = (_text(_safe(lambda: convention.name)) or "").lower() if convention is not None else ""
    return next((known for known in _CALLING_CONVENTIONS if known in name), None)


def convert_type(bv: Any, bn_type: Any, pointer_size: int = 8) -> tuple[str | None, dict[str, TypeInfo]]:
    """Convert one Binary Ninja type; return its key (``None`` for void or failure) and the type registry."""
    converter = _TypeConverter(bv, pointer_size)
    return converter.convert(bn_type), converter.registry


# -- collection -------------------------------------------------------------------------------------------


@dataclass
class _Collector:
    bv: Any
    options: ExportOptions
    image: PeImage
    base: int
    progress: Progress | None
    converter: _TypeConverter
    functions: list[Function] = field(default_factory=list)
    data: list[DataSymbol] = field(default_factory=list)
    skipped: int = 0
    details: list[str] = field(default_factory=list)
    incomplete: dict[str, int] = field(default_factory=dict)
    type_scope: TypeScope | None = None

    def tick(self, index: int, total: int, what: str) -> None:
        if self.progress is not None and index % _PROGRESS_EVERY == 0:
            self.progress(f"collecting {what} ({index}/{total})")

    def skip(self, name: str | None, address: int | None, reason: str) -> None:
        self.skipped += 1
        if len(self.details) < _MAX_DETAILS:
            where = f" at {address:#x}" if isinstance(address, int) and address >= 0 else ""
            self.details.append(f"{name or '<unnamed>'}{where}: {reason}")

    def note(self, reason: str, count: int = 1) -> None:
        if count:
            self.incomplete[reason] = self.incomplete.get(reason, 0) + count

    def converted(self, conversion: Callable[[], Any]) -> Any:
        """Run one top-level type conversion and note what it could not describe."""
        converter = self.converter
        cuts, refused, placeholders, lost = converter.cuts, converter.refused, converter.placeholders, converter.lost
        result = conversion()
        if converter.cuts != cuts:
            self.note("type_cut")
        if converter.refused != refused:
            self.note("type_table_full")
        self.note("type_bytes", converter.placeholders - placeholders)
        self.note("type_lost", converter.lost - lost)
        return result

    def type_key(self, bn_type: Any) -> str | None:
        """The key of a function's or variable's type; raw bytes of its size when it cannot be described."""
        if self.options.level is ExportLevel.PUBLICS or bn_type is None:
            return None
        return self.converted(lambda: self.converter.convert(bn_type, fallback=True))

    def rva(self, address: int) -> int | None:
        offset = address - self.base
        return offset if 0 <= offset <= 0xFFFFFFFF else None


def _names(symbol: Any, fallback: Any) -> tuple[str, str | None] | None:
    """``(procedure name, public name)``: the short (qualified) name, and the decorated name when it differs."""
    raw = _label(_safe(lambda: symbol.raw_name)) if symbol is not None else None
    short = _label(_safe(lambda: symbol.short_name)) if symbol is not None else None
    full = _label(_safe(lambda: symbol.full_name)) if symbol is not None else None
    name = short or full or raw or _label(fallback)
    if name is None:
        return None
    public = raw if raw is not None and raw != name and raw.startswith(("?", "_", "@")) else None
    return name, public


def _function_size(func: Any, start: int) -> int:
    """Length of the contiguous run of address ranges that starts at the entry point."""
    ranges = []
    for item in _safe(lambda: list(func.address_ranges), []) or []:
        low, high = _int(_safe(lambda item=item: item.start)), _int(_safe(lambda item=item: item.end))
        if low is not None and high is not None and high > low:
            ranges.append((low, high))
    ranges.sort()
    end = start
    for low, high in ranges:
        if low <= end and high > end:
            end = high
    return end - start


def _collect_functions(ctx: _Collector) -> None:
    functions = _safe(lambda: list(ctx.bv.functions), []) or []
    for index, func in enumerate(functions):
        ctx.tick(index, len(functions), "functions")
        start = _int(_safe(lambda func=func: func.start))
        symbol = _safe(lambda func=func: func.symbol)
        names = _names(symbol, _safe(lambda func=func: func.name))
        if start is None or names is None:
            ctx.skip(names[0] if names else None, start, "no usable name or address")
            continue
        if _safe(lambda: symbol.type) in _EXTERNAL_SYMBOL_TYPES:
            continue  # code in another module
        rva = ctx.rva(start)
        if rva is None:
            ctx.skip(names[0], start, "outside the image")
            continue
        size = min(_function_size(func, start), 0xFFFFFFFF)
        type_key = None
        param_names: tuple[str, ...] = ()
        function_type = _safe(lambda func=func: func.type)
        if function_type is not None and ctx.options.level is not ExportLevel.PUBLICS:
            type_key = ctx.type_key(function_type)
            if type_key is not None:
                parameters = _safe(lambda: list(function_type.parameters), []) or []
                param_names = tuple(_label(_safe(lambda item=item: item.name)) or f"arg{position + 1}"
                                    for position, item in enumerate(parameters))
        noreturn = not _flag(_safe(lambda func=func: func.can_return), True)
        local = _safe(lambda: symbol.binding) == SymbolBinding.LocalBinding
        try:
            ctx.functions.append(Function(names[0], rva, size, type_key, names[1], local, noreturn, param_names))
        except ExportError as exc:
            ctx.skip(names[0], start, f"cannot be represented ({exc})")


def _collect_data(ctx: _Collector) -> None:
    candidates = [(SymbolType.DataSymbol, symbol) for symbol in
                  _safe(lambda: list(ctx.bv.get_symbols_of_type(SymbolType.DataSymbol)), []) or []]
    candidates += [(SymbolType.ImportAddressSymbol, symbol) for symbol in
                   _safe(lambda: list(ctx.bv.get_symbols_of_type(SymbolType.ImportAddressSymbol)), []) or []]
    for index, (symbol_type, symbol) in enumerate(candidates):
        ctx.tick(index, len(candidates), "data variables")
        names = _names(symbol, None)
        address = _int(_safe(lambda symbol=symbol: symbol.address))
        if names is None or address is None:
            ctx.skip(names[0] if names else None, address, "no usable name or address")
            continue
        rva = ctx.rva(address)
        if rva is None:
            ctx.skip(names[0], address, "outside the image")
            continue
        name, public = names
        type_key = None
        if symbol_type == SymbolType.ImportAddressSymbol:
            if not name.startswith("__imp_"):
                name = "__imp_" + name
        else:
            variable = _safe(lambda address=address: ctx.bv.get_data_var_at(address))
            type_key = ctx.type_key(_safe(lambda variable=variable: variable.type) if variable is not None else None)
        local = _safe(lambda symbol=symbol: symbol.binding) == SymbolBinding.LocalBinding
        try:
            ctx.data.append(DataSymbol(name, rva, type_key, public, local))
        except ExportError as exc:
            ctx.skip(name, address, f"cannot be represented ({exc})")


def _user_type_names(bv: Any, items: list[Any]) -> set[str] | None:
    """Names of the view's user types, or ``None`` when the view cannot tell them from its other types.

    Binary Ninja keeps the types a user (or a plugin) created or edited, its
    "User Types", apart from the "System Types" its analysis added: platform
    types, types imported from type libraries and debug info, and types the
    analysis created.  ``user_type_container`` lists the user types;
    ``is_type_auto_defined`` answers for each name when the container cannot.
    """
    container = _safe(lambda: bv.user_type_container)
    names = _safe(lambda: list(container.type_names)) if container is not None else None
    if names is not None:
        return {text for text in (_text(_safe(lambda item=item: str(item))) for item in names) if text is not None}
    result = set()
    for name, _ in items:
        auto = _safe(lambda name=name: bv.is_type_auto_defined(name))
        if not isinstance(auto, bool):
            return None
        text = _text(_safe(lambda name=name: str(name)))
        if not auto and text is not None:
            result.add(text)
    return result


def _collect_types(ctx: _Collector) -> None:
    """Describe the view's named types: its user types, or every one with the ``all_types`` option.

    The types the exported functions and variables refer to were described
    with them, and those a user type refers to are described with it, so
    whatever this leaves out, every type an exported symbol or a user type
    needs is in the PDB.  The view's other types are then counted: those
    described anyway (``referenced``) and those left out.
    """
    mapping = _safe(lambda: ctx.bv.types, {}) or {}
    items = _safe(lambda: list(mapping.items()), []) or []
    user = None if ctx.options.all_types else _user_type_names(ctx.bv, items)
    others = []
    for index, (name, bn_type) in enumerate(items):
        ctx.tick(index, len(items), "types")
        if user is not None and _text(_safe(lambda name=name: str(name))) not in user:
            others.append((name, bn_type))
            continue
        ctx.converted(lambda name=name, bn_type=bn_type: ctx.converter.named_type(name, bn_type))
    if user is None:
        ctx.type_scope = TypeScope(TYPES_ALL if ctx.options.all_types else TYPES_UNCLASSIFIED, len(items))
        return
    referenced = 0
    for index, (name, bn_type) in enumerate(others):
        ctx.tick(index, len(others), "the other types")
        if ctx.converter.describes(name, bn_type):
            referenced += 1
    ctx.type_scope = TypeScope(TYPES_USER, len(items), len(items) - len(others), referenced,
                               len(others) - referenced)


def collect(bv: Any, options: ExportOptions | None = None, *, progress: Progress | None = None) -> Collection:
    """Collect the PDB model of ``bv``: identity, sections, functions, data variables and types.

    Raises :class:`NotExportable` for a view that is not a PE image with a
    CodeView (``RSDS``) record.  ``progress`` is called with a status text
    now and then; it may raise :class:`ExportCancelled` to stop.
    """
    options = options or ExportOptions()
    image = view_image(bv)
    if image is None:
        raise NotExportable("This view is not a PE image (or its headers could not be read), so no PDB can be "
                            "matched to it.")
    codeview = image.identity.codeview
    if codeview is None:
        raise NotExportable("The PE image has no CodeView (RSDS) debug record, so no debugger would load a PDB "
                            "for it.")
    pointer_size = 8 if image.identity.pe32_plus else 4
    ctx = _Collector(bv, options, image, image_base(bv), progress, _TypeConverter(bv, pointer_size))
    _collect_functions(ctx)
    if options.include_data:
        _collect_data(ctx)
    if options.level is ExportLevel.TYPES:
        _collect_types(ctx)
    if len(ctx.functions) + len(ctx.data) > MAX_SYMBOLS:
        raise ExportError(f"the view has more than {MAX_SYMBOLS} functions and data variables")
    if progress is not None:
        progress("building the PDB model")
    sections = tuple(Section(section.name, section.virtual_address, min(section.size, 0xFFFFFFFF -
                                                                         section.virtual_address + 1),
                             section.characteristics, section.header) for section in image.sections)
    module = re.split(r"[\\/]", codeview.pdb_name or default_pdb_name(bv))[-1]
    model = PdbModel(codeview.guid, codeview.age, image.identity.machine, sections, tuple(ctx.functions),
                     tuple(ctx.data), tuple(ctx.converter.registry.values()), signature=image.timestamp,
                     module_name=(module.rsplit(".", 1)[0] or "image") + ".obj")
    return Collection(model, image, ctx.skipped, tuple(ctx.details), tuple(sorted(ctx.incomplete.items())),
                      analysis_running(bv), ctx.type_scope)


# -- writing ------------------------------------------------------------------------------------------------


def _create_own_file(target: str, suffix: str) -> tuple[str, int]:
    """Create a new, randomly named ``.<name>.<random>.<suffix>`` file next to ``target`` (exclusively)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    directory, base = os.path.dirname(target), os.path.basename(target)
    for _ in range(100):
        path = os.path.join(directory, f".{base}.{secrets.token_hex(8)}.{suffix}")
        try:
            return path, os.open(path, flags, 0o666)
        except FileExistsError:
            continue
    raise FileExistsError(f"cannot create a temporary file next to {target}")


def _discard_own_file(path: str) -> None:
    """Delete the temporary file :func:`write_file_atomic` created itself (the plugin's only deletion).

    ``tests/test_structure.py`` (``DELETE_ALLOWED``) allows ``os.remove`` in this function alone.
    """
    try:
        os.remove(path)
    except OSError:
        pass


def write_file_atomic(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` through a temporary file in the same directory, then rename it into place.

    A read-only existing file is refused, as a plain ``open(path, "wb")``
    would; a replaced file keeps its permission bits.
    """
    target = os.path.abspath(path)
    if os.path.isdir(target):
        raise IsADirectoryError(f"{target} is a directory")
    if os.path.exists(target) and not os.access(target, os.W_OK):
        raise PermissionError(13, "the existing file is read-only", target)
    temporary, descriptor = _create_own_file(target, "tmp")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        try:
            info = os.lstat(target)
            if stat.S_ISREG(info.st_mode):
                os.chmod(temporary, stat.S_IMODE(info.st_mode))
        except OSError:
            pass
        os.replace(temporary, target)
    except BaseException:
        _discard_own_file(temporary)
        raise


_INCOMPLETE_TEXT = {
    "type_cut": "Types cut short (nested too deeply or too complex; the rest is described as raw bytes, void or no "
                "type): at least {count}",
    "type_bytes": "Types that could not be described (a missing or self-referencing typedef, an unsupported size or "
                  "kind, a bit-field that fits no unit of its type, or a part cut short), written as raw bytes of "
                  "their size: at least {count}",
    "type_lost": "Types, members or enumerators that could not be described and have no known size (written as no "
                 "type or void, or left out): at least {count}",
    "type_table_full": f"Types left out because the type table reached its limit of {MAX_TYPES} types: at least "
                       "{count}",
    "outside_sections": "Functions or variables outside every section of the image (such as the PE headers Binary "
                        "Ninja names), which a PDB cannot place, left out: {count}",
    "names_cut": "Names longer than a PDB record holds, shortened; debuggers may show or look up two names that differ "
                 "only after the cut as the same name (a shortened structure, union or enumeration name ends in a "
                 "digest of the whole name, which keeps those types apart): {count}",
    "names_long": f"Symbol names longer than {DEBUGGER_NAME_LIMIT} characters, which debuggers built on dbghelp "
                  "(WinDbg, cdb) may show shortened: {count}",
    "unresolved_types": "References to types that could not be described (written as no type): {count}",
    "types_not_described": "Types nested too deeply, in a typedef cycle or of an unsupported size, or bit-fields "
                           "their type cannot hold (written as the whole type): {count}",
}


def _markdown_text(text: str, limit: int = 300) -> str:
    """Untrusted text (names from the analysed binary) as literal Markdown: shortened, printable, escaped."""
    text = "".join(char if char.isprintable() else "?" for char in text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


@dataclass(frozen=True)
class ExportReport:
    """Outcome of one export: the file, its identity, counts and what was left out."""

    path: str
    pdb_name: str
    guid: str
    age: int
    level: ExportLevel
    stats: WriteStats
    skipped: int = 0
    skipped_details: tuple[str, ...] = ()
    incomplete: tuple[tuple[str, int], ...] = ()
    analysis_running: bool = False
    type_scope: TypeScope | None = None

    def incomplete_lines(self) -> list[str]:
        """One sentence per kind of detail a limit left out (empty when nothing was cut)."""
        return [_INCOMPLETE_TEXT[reason].format(count=count) for reason, count in self.incomplete
                if reason in _INCOMPLETE_TEXT and count > 0]

    def types_line(self) -> str | None:
        """Which of the view's named types the PDB describes (``None`` below the ``types`` level)."""
        scope = self.type_scope
        if scope is None:
            return None
        if scope.mode == TYPES_USER and scope.left_out:
            return (f"Named types of the view described: its {scope.user_types} user types, and {scope.referenced} of "
                    "its other types because the exported functions, variables or user types refer to them. "
                    f"{scope.left_out} other types (System Types that Binary Ninja added from the platform, type "
                    "libraries, debug info or analysis) were left out; turn on Export All Types "
                    f"(`pdb_export.allTypes`) to describe all {scope.view_types}.")
        reason = {TYPES_ALL: " (Export All Types is on)",
                  TYPES_UNCLASSIFIED: " (Binary Ninja did not tell its user types from its other types)"}
        return f"Named types of the view described: all {scope.view_types}{reason.get(scope.mode, '')}"

    def summary(self) -> str:
        stats = self.stats
        text = (f"wrote {self.path} ({stats.publics} public symbols, {stats.procedures} functions, "
                f"{stats.data_symbols} variables, {stats.type_records} type records) for GUID {self.guid} age "
                f"{self.age}")
        scope = self.type_scope
        if scope is not None and scope.mode == TYPES_USER and scope.left_out:
            text += (f"; types: {scope.user_types} user and {scope.referenced} referenced of the view's "
                     f"{scope.view_types}, {scope.left_out} left out")
        elif scope is not None:
            text += f"; types: all {scope.view_types} of the view"
        if self.skipped:
            text += f"; {self.skipped} entries skipped"
        return text

    def markdown(self) -> str:
        stats = self.stats
        lines = [f"**Wrote `{self.path}`**", "",
                 f"* Matched to the image: GUID `{self.guid}`, age {self.age} (scope: {self.level.value})",
                 f"* Public symbols: {stats.publics}", f"* Functions: {stats.procedures}",
                 f"* Global variables: {stats.data_symbols}", f"* Type records: {stats.type_records}",
                 f"* Typedef names: {stats.typedefs}"]
        types = self.types_line()
        if types is not None:
            lines.append(f"* {types}")
        if os.path.basename(self.path).lower() != self.pdb_name.lower():
            lines += ["", f"The image expects a PDB named `{_markdown_text(self.pdb_name)}`; debuggers look the PDB "
                      "up by that name, so rename the file before loading it."]
        lines += ["", "Load it in WinDbg or cdb with:", "",
                  f"    .sympath+ {os.path.dirname(self.path)}", "    .reload /f <module>"]
        if self.analysis_running:
            lines += ["", "Analysis was still running: functions and names found later are not in this PDB."]
        if self.skipped:
            lines += ["", f"{self.skipped} entries could not be exported:", ""]
            lines += [f"* {_markdown_text(detail)}" for detail in self.skipped_details]
            if self.skipped > len(self.skipped_details):
                lines.append(f"* ... and {self.skipped - len(self.skipped_details)} more")
        incomplete = self.incomplete_lines()
        if incomplete:
            lines += ["", "Described incompletely (format or work limits):", ""]
            lines += [f"* {line}" for line in incomplete]
        return "\n".join(lines) + "\n"


def export_pdb(bv: Any, path: str, options: ExportOptions | None = None, *,
               progress: Progress | None = None) -> ExportReport:
    """Collect ``bv``, write the PDB to ``path`` (through a temporary file) and report what was written."""
    options = options or ExportOptions()
    if not isinstance(path, str) or not path.strip():
        raise ExportError("an output path is required")
    collection = collect(bv, options, progress=progress)
    if progress is not None:
        progress("writing the PDB")
    result = write_pdb(collection.model, options.level, progress=progress)
    if progress is not None:
        progress("saving the file")
    write_file_atomic(path, result.data)
    codeview = collection.image.identity.codeview
    assert codeview is not None
    incomplete = dict(collection.incomplete)
    for reason, count in result.stats.incomplete().items():
        incomplete[reason] = incomplete.get(reason, 0) + count
    return ExportReport(os.path.abspath(path), codeview.pdb_name or default_pdb_name(bv),
                        "{" + str(codeview.guid).upper() + "}", codeview.age, options.level, result.stats,
                        collection.skipped, collection.skipped_details, tuple(sorted(incomplete.items())),
                        collection.analysis_running, collection.type_scope)
