"""Validated, immutable inputs of the PDB writer.

A :class:`PdbModel` describes one PE image: its CodeView identity (GUID and
age), machine, section headers, functions, data symbols and a type graph.
Addresses are RVAs (offsets from the image base).

Types form a graph keyed by :attr:`TypeInfo.key`: function prototypes, data
symbols, pointer targets, members and parameters refer to a type by its key.
A key that names no type is written as "no type" (and counted), never an
error, so a partly described graph still produces a usable PDB.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable

from .errors import ExportError

__all__ = [
    "MAX_MEMBERS",
    "MAX_NAME_BYTES",
    "MAX_PARAMETERS",
    "MAX_SECTIONS",
    "MAX_SYMBOLS",
    "MAX_TYPES",
    "SECTION_HEADER_SIZE",
    "DataSymbol",
    "Enumerator",
    "ExportLevel",
    "Function",
    "Member",
    "PdbModel",
    "Section",
    "TypeInfo",
    "TypeKind",
    "validate_name",
]

#: Longest accepted symbol, member or type name in UTF-8 bytes (records cut longer names when written).
MAX_NAME_BYTES = 16384
#: Most functions plus data symbols in one model.
MAX_SYMBOLS = 4_000_000
#: Most types in one model.
MAX_TYPES = 1_000_000
#: Most members of one structure or union and enumerators of one enumeration.
MAX_MEMBERS = 65535
#: Most parameters of one function type.
MAX_PARAMETERS = 1024
#: Most sections (a PE image has at most 96; section numbers are 16-bit).
MAX_SECTIONS = 0xFFFE
#: Size of one PE section header (``IMAGE_SECTION_HEADER``).
SECTION_HEADER_SIZE = 40
_U16 = 0xFFFF
_U32 = 0xFFFFFFFF
_U64 = (1 << 64) - 1


class ExportLevel(enum.Enum):
    """How much the PDB describes.

    * ``PUBLICS``: public symbols (``S_PUB32``) only;
    * ``PROTOTYPES``: also function and global data records with their types
      (structures, unions and enumerations are named but not described);
    * ``TYPES``: also the full definition of every user type (members,
      enumerators) and a typedef record (``S_UDT``) for every named type.
    """

    PUBLICS = "publics"
    PROTOTYPES = "prototypes"
    TYPES = "types"


class TypeKind(enum.Enum):
    """Kind of a :class:`TypeInfo`."""

    VOID = "void"
    BOOL = "bool"
    SIGNED = "signed"
    UNSIGNED = "unsigned"
    CHAR = "char"
    WCHAR = "wchar"
    FLOAT = "float"
    POINTER = "pointer"
    MODIFIER = "modifier"
    ARRAY = "array"
    FUNCTION = "function"
    STRUCT = "struct"
    CLASS = "class"
    UNION = "union"
    ENUM = "enum"
    TYPEDEF = "typedef"


#: Kinds that are basic (built-in) types.
BASIC_KINDS = frozenset({TypeKind.VOID, TypeKind.BOOL, TypeKind.SIGNED, TypeKind.UNSIGNED, TypeKind.CHAR,
                         TypeKind.WCHAR, TypeKind.FLOAT})
#: Kinds with members.
AGGREGATE_KINDS = frozenset({TypeKind.STRUCT, TypeKind.CLASS, TypeKind.UNION})
#: Kinds whose ``target`` names another type.
TARGET_KINDS = frozenset({TypeKind.POINTER, TypeKind.MODIFIER, TypeKind.ARRAY, TypeKind.FUNCTION, TypeKind.ENUM,
                          TypeKind.TYPEDEF})
#: Kinds that must have a name.
NAMED_KINDS = frozenset({TypeKind.STRUCT, TypeKind.CLASS, TypeKind.UNION, TypeKind.ENUM, TypeKind.TYPEDEF})
#: Calling conventions a function type may name.
CALLING_CONVENTIONS = frozenset({"cdecl", "stdcall", "fastcall", "thiscall", "vectorcall"})


def validate_name(value: object, what: str = "name") -> str:
    """Return ``value`` if it is a usable name: a non-empty ``str`` without NUL of at most :data:`MAX_NAME_BYTES`."""
    if not isinstance(value, str):
        raise ExportError(f"{what} must be a string, not {type(value).__name__}")
    if not value:
        raise ExportError(f"{what} must not be empty")
    if "\x00" in value:
        raise ExportError(f"{what} must not contain NUL characters")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ExportError(f"{what} is not valid Unicode (it contains a lone surrogate)") from None
    if len(encoded) > MAX_NAME_BYTES:
        raise ExportError(f"{what} is longer than {MAX_NAME_BYTES} UTF-8 bytes")
    return value


def _optional_name(value: object, what: str) -> str | None:
    return None if value is None else validate_name(value, what)


def _check_int(value: object, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ExportError(f"{what} must be an integer, not {type(value).__name__}")
    if value < low or value > high:
        raise ExportError(f"{what} {value} is outside the range {low} to {high}")
    return int(value)


def _check_bool(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise ExportError(f"{what} must be a bool")
    return value


def _tuple_of(value: object, item_type: type, what: str, limit: int) -> tuple:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (tuple, list)):
        raise ExportError(f"{what} must be a tuple")
    if len(value) > limit:
        raise ExportError(f"{what} has more than {limit} entries")
    for index, item in enumerate(value):
        if not isinstance(item, item_type):
            raise ExportError(f"{what}[{index}] is a {type(item).__name__}, not a {item_type.__name__}")
    return tuple(value)


@dataclass(frozen=True, slots=True)
class Section:
    """One PE section: name, RVA, virtual size, characteristics and (when known) its raw 40-byte header.

    The PDB keeps a verbatim copy of the image's section headers, which
    debuggers use to turn a section number and offset into an RVA; without
    ``header`` one is built from the other fields.
    """

    name: str
    virtual_address: int
    virtual_size: int
    characteristics: int = 0
    header: bytes | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or "\x00" in self.name:
            raise ExportError("section name must be a string without NUL characters")
        _check_int(self.virtual_address, "section address", 0, _U32)
        _check_int(self.virtual_size, "section size", 0, _U32)
        _check_int(self.characteristics, "section characteristics", 0, _U32)
        if self.virtual_address + self.virtual_size > _U32 + 1:
            raise ExportError(f"section {self.name!r} extends past the 32-bit RVA space")
        if self.header is not None:
            if not isinstance(self.header, (bytes, bytearray)) or len(self.header) != SECTION_HEADER_SIZE:
                raise ExportError(f"section {self.name!r}: a raw header must be {SECTION_HEADER_SIZE} bytes")
            object.__setattr__(self, "header", bytes(self.header))

    @property
    def end(self) -> int:
        return self.virtual_address + self.virtual_size

    def header_bytes(self) -> bytes:
        """The raw ``IMAGE_SECTION_HEADER``, or one built from the name, address, size and characteristics."""
        if self.header is not None:
            return self.header
        name = self.name.encode("utf-8", "replace")[:8].ljust(8, b"\x00")
        fields = (self.virtual_size, self.virtual_address, 0, 0, 0, 0)
        return (name + b"".join(value.to_bytes(4, "little") for value in fields) + bytes(4)
                + self.characteristics.to_bytes(4, "little"))


@dataclass(frozen=True, slots=True)
class Member:
    """A structure or union member: byte ``offset``, type and, for a bit-field, ``bit_size`` and ``bit_position``.

    ``bit_position`` counts from the least significant bit of the storage unit
    at ``offset``.  ``base_class`` marks a C++ base-class subobject (no name).
    """

    name: str | None
    offset: int
    type_key: str
    bit_size: int = 0
    bit_position: int = 0
    base_class: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _optional_name(self.name, "member name"))
        validate_name(self.type_key, "member type")
        _check_int(self.offset, "member offset", 0, _U64)
        _check_int(self.bit_size, "member bit size", 0, 255)
        _check_int(self.bit_position, "member bit position", 0, 255)
        _check_bool(self.base_class, "base_class")
        if not self.bit_size and self.bit_position:
            raise ExportError("only bit-field members have a bit position")
        if self.base_class and (self.name is not None or self.bit_size):
            raise ExportError("a base-class member has no name and is not a bit-field")
        if not self.base_class and self.name is None:
            raise ExportError("a member needs a name")


@dataclass(frozen=True, slots=True)
class Enumerator:
    """One enumeration constant (a signed or unsigned 64-bit value)."""

    name: str
    value: int

    def __post_init__(self) -> None:
        validate_name(self.name, "enumerator name")
        _check_int(self.value, "enumerator value", -(1 << 63), _U64)


@dataclass(frozen=True, slots=True)
class TypeInfo:
    """A node of the type graph, identified by ``key``.

    * basic kinds (``VOID`` to ``FLOAT``): ``size`` in bytes; ``name`` is the
      C spelling, used to tell ``int`` from ``long`` and ``wchar_t`` from
      ``char16_t``;
    * ``POINTER``: ``target`` (``None`` for ``void *``) and ``size``;
    * ``MODIFIER``: ``target`` with ``const`` and/or ``volatile``;
    * ``ARRAY``: element ``target``, element ``count`` and total ``size``;
    * ``FUNCTION``: return type ``target`` (``None`` for ``void``), parameter
      type keys ``params``, ``variadic`` and ``calling_convention``;
    * ``STRUCT``/``CLASS``/``UNION``: ``name``, ``size`` and ``members``;
      ``declaration`` marks a forward declaration (no members);
    * ``ENUM``: ``name``, ``size``, underlying integer type ``target`` and
      ``enumerators``;
    * ``TYPEDEF``: ``name`` for ``target``.

    ``anonymous`` marks an unnamed structure, union or enumeration (its
    ``name`` is only a placeholder such as ``<unnamed-tag>``): it gets no
    typedef record and is always described in place, never by name.
    """

    key: str
    kind: TypeKind
    size: int = 0
    name: str | None = None
    target: str | None = None
    const: bool = False
    volatile: bool = False
    count: int | None = None
    params: tuple[str, ...] = ()
    variadic: bool = False
    calling_convention: str | None = None
    members: tuple[Member, ...] = ()
    enumerators: tuple[Enumerator, ...] = ()
    declaration: bool = False
    packed: bool = False
    anonymous: bool = False

    def __post_init__(self) -> None:
        set_field = object.__setattr__
        validate_name(self.key, "type key")
        if not isinstance(self.kind, TypeKind):
            raise ExportError(f"type {self.key!r}: kind must be a TypeKind")
        kind = self.kind
        set_field(self, "name", _optional_name(self.name, "type name"))
        _check_int(self.size, "type size", 0, _U64)
        if self.target is not None:
            if kind not in TARGET_KINDS:
                raise ExportError(f"type {self.key!r}: a {kind.value} type has no target")
            validate_name(self.target, "type target")
        for flag in ("const", "volatile", "variadic", "declaration", "packed", "anonymous"):
            _check_bool(getattr(self, flag), flag)
        if self.anonymous and (kind not in AGGREGATE_KINDS and kind is not TypeKind.ENUM or self.declaration):
            raise ExportError(f"type {self.key!r}: only defined structures, classes, unions and enumerations can be "
                              "anonymous")
        set_field(self, "params", tuple(validate_name(item, "parameter type")
                                        for item in _tuple_of(self.params, str, "params", MAX_PARAMETERS)))
        set_field(self, "members", _tuple_of(self.members, Member, "members", MAX_MEMBERS))
        set_field(self, "enumerators", _tuple_of(self.enumerators, Enumerator, "enumerators", MAX_MEMBERS))
        if kind in NAMED_KINDS and self.name is None:
            raise ExportError(f"type {self.key!r}: a {kind.value} type needs a name")
        if kind is TypeKind.MODIFIER and not (self.const or self.volatile):
            raise ExportError(f"type {self.key!r}: a modifier is const, volatile or both")
        if kind is not TypeKind.MODIFIER and (self.const or self.volatile):
            raise ExportError(f"type {self.key!r}: only modifiers are const or volatile")
        if kind in (TypeKind.MODIFIER, TypeKind.ARRAY, TypeKind.TYPEDEF) and self.target is None:
            raise ExportError(f"type {self.key!r}: a {kind.value} type needs a target")
        if self.count is not None:
            if kind is not TypeKind.ARRAY:
                raise ExportError(f"type {self.key!r}: only arrays have an element count")
            _check_int(self.count, "array count", 0, _U64)
        if (self.params or self.variadic or self.calling_convention is not None) and kind is not TypeKind.FUNCTION:
            raise ExportError(f"type {self.key!r}: only function types have parameters or a calling convention")
        if self.calling_convention is not None and self.calling_convention not in CALLING_CONVENTIONS:
            raise ExportError(f"type {self.key!r}: unknown calling convention {self.calling_convention!r}")
        if self.members and kind not in AGGREGATE_KINDS:
            raise ExportError(f"type {self.key!r}: only structures, classes and unions have members")
        if self.enumerators and kind is not TypeKind.ENUM:
            raise ExportError(f"type {self.key!r}: only enumerations have enumerators")
        if self.declaration and (kind not in AGGREGATE_KINDS and kind is not TypeKind.ENUM):
            raise ExportError(f"type {self.key!r}: only structures, classes, unions and enumerations can be "
                              "declarations")
        if self.declaration and (self.members or self.enumerators):
            raise ExportError(f"type {self.key!r}: a declaration has no members")
        if self.packed and kind not in AGGREGATE_KINDS:
            raise ExportError(f"type {self.key!r}: only structures, classes and unions can be packed")

    def references(self) -> tuple[str, ...]:
        """Keys of the types this type refers to."""
        names = [self.target] if self.target is not None else []
        names += [member.type_key for member in self.members]
        names += list(self.params)
        return tuple(names)


@dataclass(frozen=True, slots=True)
class Function:
    """A function: ``name`` (unmangled, possibly qualified) at ``rva`` covering ``size`` bytes.

    ``type_key`` names its ``FUNCTION`` type (the prototype) and
    ``param_names`` the names of its parameters, in order (missing ones are
    called ``arg1``, ``arg2``...); ``public_name`` is the name of its public
    symbol (the decorated name when there is one, otherwise ``name``).
    ``local`` writes a file-static (``S_LPROC32``) record.
    """

    name: str
    rva: int
    size: int = 0
    type_key: str | None = None
    public_name: str | None = None
    local: bool = False
    noreturn: bool = False
    param_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_name(self.name, "function name")
        _check_int(self.rva, "function address", 0, _U32)
        _check_int(self.size, "function size", 0, _U32)
        object.__setattr__(self, "type_key", _optional_name(self.type_key, "function type"))
        object.__setattr__(self, "public_name", _optional_name(self.public_name, "public name"))
        _check_bool(self.local, "local")
        _check_bool(self.noreturn, "noreturn")
        object.__setattr__(self, "param_names", tuple(
            validate_name(item, "parameter name")
            for item in _tuple_of(self.param_names, str, "param_names", MAX_PARAMETERS)))

    @property
    def public(self) -> str:
        return self.public_name if self.public_name is not None else self.name


@dataclass(frozen=True, slots=True)
class DataSymbol:
    """A global variable: ``name`` at ``rva`` of type ``type_key`` (``None``: only a public symbol is written)."""

    name: str
    rva: int
    type_key: str | None = None
    public_name: str | None = None
    local: bool = False

    def __post_init__(self) -> None:
        validate_name(self.name, "data name")
        _check_int(self.rva, "data address", 0, _U32)
        object.__setattr__(self, "type_key", _optional_name(self.type_key, "data type"))
        object.__setattr__(self, "public_name", _optional_name(self.public_name, "public name"))
        _check_bool(self.local, "local")

    @property
    def public(self) -> str:
        return self.public_name if self.public_name is not None else self.name


#: ``IMAGE_FILE_MACHINE_*`` values the writer accepts (x86, x64, ARM64, ARMv7 Thumb-2, ARM64EC), with the pointer
#: size of each.
MACHINES = MappingProxyType({0x014C: 4, 0x8664: 8, 0xAA64: 8, 0x01C4: 4, 0xA641: 8})


@dataclass(frozen=True, slots=True)
class PdbModel:
    """Everything one PDB describes.

    ``guid`` and ``age`` must equal the image's CodeView (``RSDS``) record, or
    debuggers refuse the PDB.  ``signature`` is the info stream's time stamp
    (debuggers match on the GUID; 0 is fine).  ``module_name`` names the one
    module the PDB holds.
    """

    guid: uuid.UUID
    age: int
    machine: int
    sections: tuple[Section, ...]
    functions: tuple[Function, ...] = ()
    data: tuple[DataSymbol, ...] = ()
    types: tuple[TypeInfo, ...] = ()
    signature: int = 0
    module_name: str = "pdb-export"
    _type_map: dict = field(default=None, init=False, repr=False, compare=False)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        set_field = object.__setattr__
        if not isinstance(self.guid, uuid.UUID):
            raise ExportError("guid must be a uuid.UUID")
        _check_int(self.age, "age", 0, _U32)
        _check_int(self.signature, "signature", 0, _U32)
        _check_int(self.machine, "machine", 0, _U16)
        if self.machine not in MACHINES:
            raise ExportError(f"unsupported machine type {self.machine:#06x}")
        validate_name(self.module_name, "module name")
        set_field(self, "sections", _tuple_of(self.sections, Section, "sections", MAX_SECTIONS))
        functions = _tuple_of(self.functions, Function, "functions", MAX_SYMBOLS)
        data = _tuple_of(self.data, DataSymbol, "data", MAX_SYMBOLS)
        if len(functions) + len(data) > MAX_SYMBOLS:
            raise ExportError(f"more than {MAX_SYMBOLS} symbols")
        set_field(self, "functions", functions)
        set_field(self, "data", data)
        by_key = type_map(_tuple_of(self.types, TypeInfo, "types", MAX_TYPES))
        set_field(self, "types", tuple(by_key.values()))
        set_field(self, "_type_map", by_key)

    @property
    def pointer_size(self) -> int:
        return MACHINES[self.machine]

    def type(self, key: str | None) -> TypeInfo | None:
        """The type with ``key`` (``None`` for ``None`` or an unknown key)."""
        return None if key is None else self._type_map.get(key)

    def section_of(self, rva: int) -> tuple[int, int] | None:
        """``(1-based section number, offset)`` of the first section that holds ``rva``, or ``None``."""
        for number, section in enumerate(self.sections, 1):
            if section.virtual_address <= rva < section.end:
                return number, rva - section.virtual_address
        return None


def type_map(types: Iterable[TypeInfo]) -> dict[str, TypeInfo]:
    """``{key: type}`` of ``types``; identical duplicates merge, a key defined twice differently is an error."""
    result: dict[str, TypeInfo] = {}
    for info in types:
        previous = result.get(info.key)
        if previous is not None and previous != info:
            raise ExportError(f"conflicting definitions for type {info.key!r}")
        result[info.key] = info
    return result
