"""CodeView constants and the record encoding shared by the PDB writer and reader.

CodeView is the debug-information format inside a PDB: *type records*
(leaves, kinds ``LF_*``) live in the TPI stream and *symbol records* (kinds
``S_*``) in the module, global and public symbol streams.  Both kinds of
record start with a 16-bit length (which does not count itself) and a 16-bit
kind and are aligned to 4 bytes.  Type indices below 0x1000 name built-in
("simple") types: bits 0 to 7 select the basic type and bits 8 to 11 a
pointer mode.  The values here follow the public CodeView documentation
(``cvinfo.h`` in Microsoft's microsoft-pdb repository and the LLVM project's
PDB and CodeView documentation).
"""

from __future__ import annotations

from types import MappingProxyType

from .byte_reader import ByteReader
from .errors import ExportError, ParseError

__all__ = [
    "MAX_RECORD_LENGTH",
    "decode_name",
    "encode_name",
    "encode_numeric",
    "frame_symbol",
    "frame_type",
    "pad_leaf",
    "read_numeric",
    "simple_type_name",
]

#: Largest record (length prefix included) any CodeView producer writes; LLVM uses the same limit.
MAX_RECORD_LENGTH = 0xFF00
#: Items the writer handles between two calls of its ``progress`` callback inside one phase.
PROGRESS_EVERY = 4096
#: The first type index that names a record in the TPI or IPI stream.
FIRST_TYPE_INDEX = 0x1000

# -- type record (leaf) kinds -------------------------------------------------------------------------
LF_VTSHAPE = 0x000A
LF_MODIFIER = 0x1001
LF_POINTER = 0x1002
LF_PROCEDURE = 0x1008
LF_MFUNCTION = 0x1009
LF_ARGLIST = 0x1201
LF_FIELDLIST = 0x1203
LF_BITFIELD = 0x1205
LF_METHODLIST = 0x1206
LF_BCLASS = 0x1400
LF_VBCLASS = 0x1401
LF_IVBCLASS = 0x1402
LF_INDEX = 0x1404
LF_VFUNCTAB = 0x1409
LF_ENUMERATE = 0x1502
LF_ARRAY = 0x1503
LF_CLASS = 0x1504
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_ENUM = 0x1507
LF_ALIAS = 0x150A
LF_MEMBER = 0x150D
LF_STMEMBER = 0x150E
LF_METHOD = 0x150F
LF_NESTTYPE = 0x1510
LF_ONEMETHOD = 0x1511
LF_INTERFACE = 0x1519
LF_FUNC_ID = 0x1601
LF_MFUNC_ID = 0x1602
LF_BUILDINFO = 0x1603
LF_SUBSTR_LIST = 0x1604
LF_STRING_ID = 0x1605
LF_UDT_SRC_LINE = 0x1606
LF_UDT_MOD_SRC_LINE = 0x1607
LF_CLASS2 = 0x1608
LF_STRUCTURE2 = 0x1609
LF_UNION2 = 0x160A
LF_INTERFACE2 = 0x160B

#: Leaves that define a structure-like user type (``struct``, ``class``, ``interface``).
CLASS_LEAVES = frozenset({LF_CLASS, LF_STRUCTURE, LF_INTERFACE})
#: Every leaf whose hash is the hash of its name when it is a definition (LLVM ``getHashForUdt``).
TAG_LEAVES = frozenset({LF_CLASS, LF_STRUCTURE, LF_INTERFACE, LF_UNION, LF_ENUM})

# -- numeric leaves ---------------------------------------------------------------------------------
LF_NUMERIC = 0x8000
LF_CHAR = 0x8000
LF_SHORT = 0x8001
LF_USHORT = 0x8002
LF_LONG = 0x8003
LF_ULONG = 0x8004
LF_QUADWORD = 0x8009
LF_UQUADWORD = 0x800A
LF_OCTWORD = 0x8017
LF_UOCTWORD = 0x8018
#: Integer numeric leaves: (size in bytes, signed).
_NUMERIC_INTEGERS = MappingProxyType({
    LF_CHAR: (1, True), LF_SHORT: (2, True), LF_USHORT: (2, False), LF_LONG: (4, True), LF_ULONG: (4, False),
    LF_QUADWORD: (8, True), LF_UQUADWORD: (8, False), LF_OCTWORD: (16, True), LF_UOCTWORD: (16, False),
})

# -- field attributes, properties and pointer attributes ---------------------------------------------------
#: ``CV_fldattr_t`` access values.
ACCESS_PRIVATE = 1
ACCESS_PROTECTED = 2
ACCESS_PUBLIC = 3
#: ``CV_prop_t`` bits.
PROP_PACKED = 0x0001
PROP_FWDREF = 0x0080
PROP_SCOPED = 0x0100
PROP_HAS_UNIQUE_NAME = 0x0200
#: ``CV_ptrtype_e`` values.
PTR_NEAR32 = 0x0A
PTR_64 = 0x0C
#: ``LF_MODIFIER`` attribute bits.
MOD_CONST = 0x0001
MOD_VOLATILE = 0x0002
MOD_UNALIGNED = 0x0004
#: ``CV_call_e`` calling conventions used here.
CALL_NEAR_C = 0x00
CALL_NEAR_FAST = 0x04
CALL_NEAR_STD = 0x07
CALL_THISCALL = 0x0B
CALL_NEAR_VECTOR = 0x18

# -- symbol record kinds -------------------------------------------------------------------------------
S_END = 0x0006
S_FRAMEPROC = 0x1012
S_OBJNAME = 0x1101
S_THUNK32 = 0x1102
S_BLOCK32 = 0x1103
S_LABEL32 = 0x1105
S_REGISTER = 0x1106
S_CONSTANT = 0x1107
S_UDT = 0x1108
S_BPREL32 = 0x110B
S_LDATA32 = 0x110C
S_GDATA32 = 0x110D
S_PUB32 = 0x110E
S_LPROC32 = 0x110F
S_GPROC32 = 0x1110
S_REGREL32 = 0x1111
S_LTHREAD32 = 0x1112
S_GTHREAD32 = 0x1113
S_PROCREF = 0x1125
S_DATAREF = 0x1126
S_LPROCREF = 0x1127
S_SECTION = 0x1136
S_COFFGROUP = 0x1137
S_COMPILE3 = 0x113C
S_ENVBLOCK = 0x113D
S_LOCAL = 0x113E
S_LPROC32_ID = 0x1146
S_GPROC32_ID = 0x1147
S_BUILDINFO = 0x114C
S_PROC_ID_END = 0x114F

#: ``S_PUB32`` flags (``CV_PUBSYMFLAGS``).
PUBLIC_CODE = 0x1
PUBLIC_FUNCTION = 0x2
#: ``S_GPROC32`` flag (``CV_PROCFLAGS``): the function does not return.
PROC_NEVER_RETURNS = 0x08
#: ``CV_SIGNATURE_C13``: the first four bytes of every module symbol stream.
CV_SIGNATURE_C13 = 4
#: ``S_COMPILE3`` language and the machine value of the processors used here (``CV_CPU_TYPE_e``).
CV_CFL_C = 0x00
CV_CFL_CXX = 0x01
CV_CFL_LINK = 0x07
CV_CPU_INTEL_80386 = 0x03
CV_CPU_X64 = 0xD0
CV_CPU_ARM64 = 0xF6
CV_CPU_ARMNT = 0xF4

# -- simple (built-in) type indices ---------------------------------------------------------------------
T_NOTYPE = 0x0000
T_VOID = 0x0003
T_HRESULT = 0x0008
T_CHAR = 0x0010
T_SHORT = 0x0011
T_LONG = 0x0012
T_QUAD = 0x0013
T_OCT = 0x0014
T_UCHAR = 0x0020
T_USHORT = 0x0021
T_ULONG = 0x0022
T_UQUAD = 0x0023
T_UOCT = 0x0024
T_BOOL08 = 0x0030
T_BOOL16 = 0x0031
T_BOOL32 = 0x0032
T_BOOL64 = 0x0033
T_REAL32 = 0x0040
T_REAL64 = 0x0041
T_REAL80 = 0x0042
T_REAL128 = 0x0043
T_REAL16 = 0x0046
T_RCHAR = 0x0070
T_WCHAR = 0x0071
T_INT2 = 0x0072
T_UINT2 = 0x0073
T_INT4 = 0x0074
T_UINT4 = 0x0075
T_INT8 = 0x0076
T_UINT8 = 0x0077
T_INT16 = 0x0078
T_UINT16 = 0x0079
T_CHAR16 = 0x007A
T_CHAR32 = 0x007B
T_CHAR8 = 0x007C
#: Pointer modes of simple type indices (bits 8 to 11).
MODE_DIRECT = 0
MODE_NEAR32 = 4
MODE_NEAR64 = 6

#: C spelling and size of each simple type (the reader's type printer and the writer's checks use it).
SIMPLE_TYPES = MappingProxyType({
    T_NOTYPE: ("<no type>", 0), T_VOID: ("void", 0), T_HRESULT: ("HRESULT", 4),
    T_CHAR: ("signed char", 1), T_SHORT: ("short", 2), T_LONG: ("long", 4), T_QUAD: ("__int64", 8),
    T_OCT: ("__int128", 16), T_UCHAR: ("unsigned char", 1), T_USHORT: ("unsigned short", 2),
    T_ULONG: ("unsigned long", 4), T_UQUAD: ("unsigned __int64", 8), T_UOCT: ("unsigned __int128", 16),
    T_BOOL08: ("bool", 1), T_BOOL16: ("__bool16", 2), T_BOOL32: ("__bool32", 4), T_BOOL64: ("__bool64", 8),
    T_REAL32: ("float", 4), T_REAL64: ("double", 8), T_REAL80: ("long double", 10), T_REAL128: ("__float128", 16),
    T_REAL16: ("__half", 2), T_RCHAR: ("char", 1), T_WCHAR: ("wchar_t", 2), T_INT2: ("__int16", 2),
    T_UINT2: ("unsigned __int16", 2), T_INT4: ("int", 4), T_UINT4: ("unsigned int", 4), T_INT8: ("__int64", 8),
    T_UINT8: ("unsigned __int64", 8), T_INT16: ("__int128", 16), T_UINT16: ("unsigned __int128", 16),
    T_CHAR16: ("char16_t", 2), T_CHAR32: ("char32_t", 4), T_CHAR8: ("char8_t", 1),
})


def simple_type_name(index: int) -> str | None:
    """C spelling of a simple type index (``int``, ``char *`` for pointer modes); ``None`` if not simple."""
    if index < 0 or index >= FIRST_TYPE_INDEX:
        return None
    entry = SIMPLE_TYPES.get(index & 0xFF)
    if entry is None:
        return None
    mode = (index >> 8) & 0xF
    if mode == MODE_DIRECT:
        return entry[0]
    if mode in (MODE_NEAR32, MODE_NEAR64) and not index >> 12:
        return entry[0] + " *"
    return None


def encode_numeric(value: int) -> bytes:
    """Encode an integer as a CodeView numeric leaf (the shortest form that holds it)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ExportError(f"numeric leaf value must be an integer, not {type(value).__name__}")
    if 0 <= value < LF_NUMERIC:
        return value.to_bytes(2, "little")
    # Non-negative values use the unsigned forms and negative values the signed ones, as LLVM and MSVC do.
    forms = ((LF_USHORT, 2), (LF_ULONG, 4), (LF_UQUADWORD, 8), (LF_UOCTWORD, 16)) if value >= 0 else (
        (LF_CHAR, 1), (LF_SHORT, 2), (LF_LONG, 4), (LF_QUADWORD, 8), (LF_OCTWORD, 16))
    for kind, size in forms:
        try:
            return kind.to_bytes(2, "little") + value.to_bytes(size, "little", signed=value < 0)
        except OverflowError:
            continue
    raise ExportError(f"numeric leaf value {value} does not fit in 128 bits")


def read_numeric(reader: ByteReader) -> int:
    """Decode a numeric leaf at the reader's position (integer leaves only)."""
    leaf = reader.u16()
    if leaf < LF_NUMERIC:
        return leaf
    form = _NUMERIC_INTEGERS.get(leaf)
    if form is None:
        raise ParseError(f"unsupported numeric leaf {leaf:#06x}", reader.pos - 2)
    size, signed = form
    value = reader.uint(size)
    if signed and value >> (size * 8 - 1):
        value -= 1 << (size * 8)
    return value


def encode_name(name: str, limit: int) -> tuple[bytes, bool]:
    """``name`` as NUL-terminated UTF-8 of at most ``limit`` bytes before the NUL; also whether it was cut.

    A cut never splits a UTF-8 sequence.
    """
    raw = name.encode("utf-8", "replace")
    if len(raw) <= limit:
        return raw + b"\x00", False
    cut = raw[:max(limit, 0)].decode("utf-8", "ignore").encode("utf-8")
    return cut + b"\x00", True


def decode_name(reader: ByteReader, max_len: int = 0xFFFF) -> str:
    """Read a NUL-terminated name (UTF-8; invalid bytes are replaced)."""
    return reader.cstring(max_len).decode("utf-8", "replace")


def pad_leaf(data: bytes, base: int = 0) -> bytes:
    """Pad a field-list sub-record (or a type record) to 4 bytes with ``LF_PADn`` bytes.

    ``base`` is the offset at which ``data`` starts inside its record; each pad
    byte is ``0xF0`` plus the number of bytes left to the boundary.
    """
    missing = -(base + len(data)) % 4
    return data + bytes(0xF0 + count for count in range(missing, 0, -1))


def frame_type(kind: int, payload: bytes) -> bytes:
    """A complete type record: length, kind, ``payload`` and ``LF_PADn`` padding to 4 bytes."""
    body = pad_leaf(kind.to_bytes(2, "little") + payload, 2)
    if len(body) + 2 > MAX_RECORD_LENGTH:
        raise ExportError(f"type record of kind {kind:#06x} is longer than {MAX_RECORD_LENGTH} bytes")
    return len(body).to_bytes(2, "little") + body


def frame_symbol(kind: int, payload: bytes) -> bytes:
    """A complete symbol record: length, kind, ``payload`` and zero padding to 4 bytes."""
    body = kind.to_bytes(2, "little") + payload
    body += bytes(-(len(body) + 2) % 4)
    if len(body) + 2 > MAX_RECORD_LENGTH:
        raise ExportError(f"symbol record of kind {kind:#06x} is longer than {MAX_RECORD_LENGTH} bytes")
    return len(body).to_bytes(2, "little") + body
