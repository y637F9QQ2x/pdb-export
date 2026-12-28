"""Crafted PDBs whose internal counts, offsets and shared streams ask the reader for far more work than their size.

Each builder takes a ``scale`` and returns a PDB whose size grows linearly
with it, while the work a naive reader would do on it grows faster (with the
square of the scale, or by a large factor per byte).  The property tests in
``test_core_fuzz.py`` run the reader and every query over them and check that
the work stays linear in the file's size.  The files use 512-byte blocks, so
their size follows their contents closely.
"""

from __future__ import annotations

from samples import GUID, SECTIONS

from pdb_export.core import codeview as cv
from pdb_export.core.gsi import BITMAP_WORDS, GSI_HASH_SIGNATURE, GSI_HASH_VERSION, IPHR_HASH
from pdb_export.core.hashing import hash_v1
from pdb_export.core.info import PDB_VERSION_VC70, STRING_TABLE_SIGNATURE
from pdb_export.core.models import DataSymbol, Function, PdbModel, TypeInfo, TypeKind
from pdb_export.core.msf import build_msf, read_msf
from pdb_export.core.symbols import ProcInput, build_module_symbols
from pdb_export.core.tpi import TypeTable
from pdb_export.core.writer import (
    STREAM_DBI,
    STREAM_GLOBALS,
    STREAM_INFO,
    STREAM_MODULE,
    STREAM_NAMES,
    STREAM_SYMBOLS,
    STREAM_TPI,
    write_pdb,
)

K = TypeKind
BLOCK_SIZE = 512


def u16(value: int) -> bytes:
    return value.to_bytes(2, "little")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "little")


def streams_of(model: PdbModel) -> list[bytes]:
    return [stream or b"" for stream in read_msf(write_pdb(model).data).streams]


def pack(streams: list[bytes]) -> bytes:
    return build_msf(streams, BLOCK_SIZE)


def dbi_parts(dbi: bytes) -> tuple[bytes, list[bytes]]:
    """The DBI header and its substreams: modules, contributions, section map, files, server map, EC, debug."""
    sizes = [int.from_bytes(dbi[offset:offset + 4], "little", signed=True) for offset in range(24, 44, 4)]
    sizes += [int.from_bytes(dbi[52:56], "little", signed=True), int.from_bytes(dbi[48:52], "little", signed=True)]
    parts, position = [], 64
    for size in sizes:
        parts.append(dbi[position:position + size])
        position += size
    return dbi[:64], parts


def dbi_from(header: bytes, parts: list[bytes]) -> bytes:
    out = bytearray(header)
    for offset, part in zip((24, 28, 32, 36, 40, 52, 48), parts):
        out[offset:offset + 4] = u32(len(part))
    return bytes(out) + b"".join(parts)


def functions_model(count: int) -> PdbModel:
    """``count`` functions with one parameter each, all of one prototype."""
    types = (TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("f", K.FUNCTION, target="int", params=("int",)))
    functions = tuple(Function(f"f{index}", 0x1000 + index % 0x800, 1, "f", param_names=("a",))
                      for index in range(count))
    return PdbModel(GUID, 1, 0x8664, SECTIONS, functions, types=types)


def empty_streams() -> list[bytes]:
    return streams_of(PdbModel(GUID, 1, 0x8664, SECTIONS, types=(TypeInfo("int", K.SIGNED, 4, "int"),)))


def heavy_procedures(table: TypeTable, count: int, *, arguments: int = 1024, name_length: int = 4000) -> list[int]:
    """``count`` distinct procedure types of ``arguments`` parameters, each a pointer to a structure with a
    ``name_length``-character name (their return type too)."""
    target = table.add(cv.LF_STRUCTURE, u16(0) + u16(cv.PROP_FWDREF) + bytes(12) + cv.encode_numeric(0)
                       + b"s" * name_length + b"\x00")
    target = table.add(cv.LF_POINTER, u32(target) + u32(cv.PTR_64 | (8 << 13)))
    arglist = table.add(cv.LF_ARGLIST, u32(arguments) + u32(target) * arguments)
    # The (unchecked) parameter count field tells the records apart, so the table does not merge them.
    return [table.add(cv.LF_PROCEDURE, u32(target) + bytes(2) + u16(number) + u32(arglist)) for number in range(count)]


def crafted_pdb(table: TypeTable, function_types: list[int], variable_types: list[int]) -> bytes:
    """A PDB with the type records of ``table``: one function (with one parameter) of each type in
    ``function_types`` and one global variable of each type in ``variable_types``."""
    model = PdbModel(GUID, 1, 0x8664, SECTIONS, types=(TypeInfo("int", K.SIGNED, 4, "int"),),
                     data=tuple(DataSymbol(f"g{number}", 0x3000 + number % 0x200, "int")
                                for number in range(len(variable_types))))
    streams = streams_of(model)
    procedures = [ProcInput(f"f{number}", 1, number % 0x800, 1, index, params=(("a", index),))
                  for number, index in enumerate(function_types)]
    module, _, _ = build_module_symbols(procedures, "crafted.obj", cv.CV_CPU_X64)
    streams[STREAM_MODULE] = u32(cv.CV_SIGNATURE_C13) + module + u32(0)
    dbi = bytearray(streams[STREAM_DBI])
    dbi[64 + 36:64 + 40] = u32(4 + len(module))  # the module's symbol byte count
    streams[STREAM_DBI] = bytes(dbi)
    records, position, types = bytearray(streams[STREAM_SYMBOLS]), 0, iter(variable_types)
    while position < len(records):
        if int.from_bytes(records[position + 2:position + 4], "little") == cv.S_GDATA32:
            records[position + 4:position + 8] = u32(next(types))
        position += 2 + int.from_bytes(records[position:position + 2], "little")
    streams[STREAM_SYMBOLS] = bytes(records)
    streams[STREAM_TPI] = table.stream(None)
    return pack(streams)


# -- the amplifiers -----------------------------------------------------------------------------------------


def shared_module_streams(scale: int) -> bytes:
    """``60 * scale`` module records all name one symbol stream of ``30 * scale`` procedures."""
    streams = streams_of(functions_model(30 * scale))
    header, parts = dbi_parts(streams[STREAM_DBI])
    parts[0] = parts[0] * (60 * scale)
    streams[STREAM_DBI] = dbi_from(header, parts)
    return pack(streams)


def module_prefixes(scale: int) -> bytes:
    """Module records name one stream with every symbol byte count that ends on a record boundary."""
    streams = streams_of(functions_model(30 * scale))
    module = streams[STREAM_MODULE]
    header, parts = dbi_parts(streams[STREAM_DBI])
    total = int.from_bytes(parts[0][36:40], "little")
    copies, position = [], 4
    while position < total:
        position += 2 + int.from_bytes(module[position:position + 2], "little")
        copy = bytearray(parts[0])
        copy[36:40] = u32(position)
        copies.append(bytes(copy))
    parts[0] = b"".join(copies)
    streams[STREAM_DBI] = dbi_from(header, parts)
    return pack(streams)


def false_procedure_ends(scale: int) -> bytes:
    """Every procedure's ``end`` points far past its scope, or back to the start of the stream."""
    streams = streams_of(functions_model(100 * scale))
    module = bytearray(streams[STREAM_MODULE])
    position = 4
    while position + 4 <= len(module):
        if int.from_bytes(module[position + 2:position + 4], "little") in (cv.S_GPROC32, cv.S_LPROC32):
            module[position + 8:position + 12] = u32(0xFFFFFFF0 if position % 8 else 4)
        position += 2 + int.from_bytes(module[position:position + 2], "little")
    streams[STREAM_MODULE] = bytes(module)
    return pack(streams)


def shared_heavy_type(scale: int) -> bytes:
    """One procedure type of 2048 parameters with 4000-character names, shared by every symbol."""
    table = TypeTable()
    procedure = heavy_procedures(table, 1, arguments=2048)[0]
    return crafted_pdb(table, [procedure] * (150 * scale), [procedure] * (20 * scale))


def many_heavy_types(scale: int) -> bytes:
    """``12 * scale`` distinct procedure types like the one above, one per function and variable."""
    table = TypeTable()
    procedures = heavy_procedures(table, 12 * scale)
    return crafted_pdb(table, procedures, procedures)


def shared_field_list(scale: int) -> bytes:
    """``40 * scale`` structure definitions share one field list of ``80 * scale`` members."""
    table = TypeTable()
    member = cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + u16(3) + u32(cv.T_INT4) + cv.encode_numeric(0)
                         + b"m\x00")
    field = table.add_fieldlist([member] * (80 * scale))
    for number in range(40 * scale):
        table.add(cv.LF_STRUCTURE, u16(1) + u16(0) + u32(field) + bytes(8) + cv.encode_numeric(4)
                  + f"t{number}".encode() + b"\x00")
    return crafted_pdb(table, [], [])


def field_list_chain(scale: int) -> bytes:
    """``120 * scale`` field-list records, each continued (``LF_INDEX``) by the one before: every index starts a
    list that runs through all earlier ones."""
    table = TypeTable()
    previous = None
    for number in range(120 * scale):
        payload = cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + u16(3) + u32(cv.T_INT4)
                              + cv.encode_numeric(number) + b"m\x00")
        if previous is not None:
            payload += cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + u32(previous)
        previous = table.add(cv.LF_FIELDLIST, payload)
    assert previous is not None
    table.add(cv.LF_STRUCTURE, u16(1) + u16(0) + u32(previous) + bytes(8) + cv.encode_numeric(4) + b"head\x00")
    return crafted_pdb(table, [], [])


def repeated_hash_records(scale: int) -> bytes:
    """The global hash table lists one record with a 4000-byte name ``300 * scale`` times in its bucket."""
    streams = empty_streams()
    name = b"n" * 4000
    body = u16(cv.S_GDATA32) + u32(cv.T_INT4) + u32(0) + u16(1) + name + b"\x00"
    body += bytes(-(len(body) + 2) % 4)
    streams[STREAM_SYMBOLS] = u16(len(body)) + body
    bucket = hash_v1(name) % IPHR_HASH
    bitmap = [0] * BITMAP_WORDS
    bitmap[bucket // 32] |= 1 << (bucket % 32)
    entries = (u32(1) + u32(1)) * (300 * scale)
    buckets = b"".join(u32(word) for word in bitmap) + u32(0)
    streams[STREAM_GLOBALS] = (u32(GSI_HASH_SIGNATURE) + u32(GSI_HASH_VERSION) + u32(len(entries))
                               + u32(len(buckets)) + entries + buckets)
    return pack(streams)


def string_table_suffixes(scale: int) -> bytes:
    """The /names hash table names every offset of a ``1300 * scale``-character string: every suffix of it."""
    streams = empty_streams()
    buffer = b"\x00" + b"x" * (1300 * scale) + b"\x00"
    offsets = range(1, len(buffer) - 1)
    streams[STREAM_NAMES] = (u32(STRING_TABLE_SIGNATURE) + u32(1) + u32(len(buffer)) + buffer + u32(len(offsets))
                             + b"".join(u32(offset) for offset in offsets) + u32(len(offsets)))
    return pack(streams)


def full_named_stream_map(scale: int) -> bytes:
    """A named stream map of ``512 * scale`` buckets, all present: probing crosses the whole table."""
    streams = empty_streams()
    capacity = 512 * scale
    names = b"/names\x00"
    streams[STREAM_INFO] = (u32(PDB_VERSION_VC70) + u32(0) + u32(1) + GUID.bytes_le + u32(len(names)) + names
                            + u32(capacity) + u32(capacity) + u32(capacity // 32) + u32(0xFFFFFFFF) * (capacity // 32)
                            + u32(0) + (u32(0) + u32(STREAM_NAMES)) * capacity + u32(0))
    return pack(streams)


def procedure_graph(scale: int) -> bytes:
    """``30 * scale`` procedure types, each taking the previous one twice: renderings would double per level."""
    table = TypeTable()
    previous = table.add(cv.LF_ARGLIST, u32(0))
    procedures = []
    for number in range(30 * scale):
        arglist = table.add(cv.LF_ARGLIST, u32(2) + u32(previous) + u32(previous) + u32(number))
        previous = table.add(cv.LF_PROCEDURE, u32(cv.T_VOID) + bytes(2) + u16(2) + u32(arglist))
        procedures.append(previous)
    return crafted_pdb(table, procedures, procedures)


def cyclic_types(scale: int) -> bytes:
    """``40 * scale`` groups of a pointer, modifier, array, procedure and field list that lead back to themselves."""
    table = TypeTable()
    procedures = []
    for number in range(40 * scale):
        base = table.end
        table.add(cv.LF_POINTER, u32(base) + u32(cv.PTR_64 | (8 << 13)) + u32(number))
        table.add(cv.LF_MODIFIER, u32(base + 1) + u16(cv.MOD_CONST) + u32(number))
        table.add(cv.LF_ARRAY, u32(base + 2) + u32(cv.T_UQUAD) + cv.encode_numeric(16) + b"\x00" + u32(number))
        table.add(cv.LF_ARGLIST, u32(2) + u32(base + 4) + u32(base) + u32(number))
        table.add(cv.LF_PROCEDURE, u32(base + 4) + bytes(2) + u16(2) + u32(base + 3) + u32(number))
        table.add(cv.LF_FIELDLIST, cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + u16(3) + u32(base + 2)
                                               + cv.encode_numeric(number) + b"m\x00")
                  + cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + u32(base + 5))
        table.add(cv.LF_STRUCTURE, u16(1) + u16(0) + u32(base + 5) + bytes(8) + cv.encode_numeric(8)
                  + f"c{number}".encode() + b"\x00")
        procedures.append(base + 4)
    return crafted_pdb(table, procedures, procedures)


def deep_pointer_chain(scale: int) -> bytes:
    """``400 * scale`` pointers, each to the one before: far deeper than any rendering follows."""
    table = TypeTable()
    target = table.add(cv.LF_STRUCTURE, u16(0) + u16(cv.PROP_FWDREF) + bytes(12) + cv.encode_numeric(0) + b"s\x00")
    for _ in range(400 * scale):
        target = table.add(cv.LF_POINTER, u32(target) + u32(cv.PTR_64 | (8 << 13)))
    return crafted_pdb(table, [target], [target])


#: Every amplifier, by name.
AMPLIFIERS = {builder.__name__: builder for builder in (
    shared_module_streams, module_prefixes, false_procedure_ends, shared_heavy_type, many_heavy_types,
    shared_field_list, field_list_chain, repeated_hash_records, string_table_suffixes, full_named_stream_map,
    procedure_graph, cyclic_types, deep_pointer_chain)}
