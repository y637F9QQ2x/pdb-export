"""The PDB reader's checks: every malformed or inconsistent stream raises ParseError (never anything else)."""

from __future__ import annotations

import dataclasses

import pytest
from samples import GUID, SECTIONS, sample_model

from pdb_export.core import codeview as cv
from pdb_export.core import reader as reader_module
from pdb_export.core.byte_reader import ByteReader
from pdb_export.core.errors import ExportError, ParseError
from pdb_export.core.gsi import BITMAP_WORDS
from pdb_export.core.info import build_info_stream
from pdb_export.core.models import DataSymbol, Function, PdbModel, TypeInfo, TypeKind
from pdb_export.core.msf import build_msf, read_msf
from pdb_export.core.reader import ReadBudget, read_pdb
from pdb_export.core.symbols import ProcInput, build_module_symbols
from pdb_export.core.tpi import TypeTable
from pdb_export.core.writer import (
    STREAM_DBI,
    STREAM_GLOBALS,
    STREAM_INFO,
    STREAM_MODULE,
    STREAM_NAMES,
    STREAM_PUBLICS,
    STREAM_SECTION_HEADERS,
    STREAM_SYMBOLS,
    STREAM_TPI,
    STREAM_TPI_HASH,
    write_pdb,
)

K = TypeKind
BASE = write_pdb(sample_model()).data


def streams_of(data: bytes = BASE) -> list[bytes]:
    return [stream or b"" for stream in read_msf(data).streams]


def rebuild(index: int, stream: bytes, data: bytes = BASE) -> bytes:
    streams = streams_of(data)
    streams[index] = stream
    return build_msf(streams)


def patch(index: int, offset: int, value: bytes, data: bytes = BASE) -> bytes:
    stream = bytearray(streams_of(data)[index])
    stream[offset:offset + len(value)] = value
    return rebuild(index, bytes(stream), data)


def u16(value: int) -> bytes:
    return value.to_bytes(2, "little")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "little", signed=value < 0)


def expect(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message) as info:
        read_pdb(data)
    assert not info.value.internal, info.value


def test_info_and_names_errors():
    expect(rebuild(STREAM_INFO, b"\x00" * 8), "truncated")
    expect(rebuild(STREAM_NAMES, b"\x00" * 16), "bad signature")
    no_names = rebuild(STREAM_INFO, build_info_stream(GUID, 3, 0, []))
    assert read_pdb(no_names).names is None
    expect(rebuild(STREAM_INFO, build_info_stream(GUID, 3, 0, [("/names", 99)])), "/names stream: stream 99")


def test_type_stream_errors():
    tpi = streams_of()[STREAM_TPI]
    expect(patch(STREAM_TPI, 4, u32(20)), "header sizes")
    expect(patch(STREAM_TPI, 8, u32(0x2000)), "type index range")
    end = int.from_bytes(tpi[12:16], "little")
    expect(patch(STREAM_TPI, 12, u32(end - 1)), "holds")
    expect(patch(STREAM_TPI, 56, u16(1)), "too short")
    expect(patch(STREAM_TPI, 20, u16(77)), "TPI hash stream: stream 77")
    expect(patch(STREAM_TPI, 24, u32(2)), "unsupported TPI hash layout")
    expect(patch(STREAM_TPI, 36, u32(8)), "one value per record")
    expect(patch(STREAM_TPI, 32, u32(0x7FFFFFF0)), "outside the hash stream")
    expect(patch(STREAM_TPI, 44, u32(12)), "8-byte entries")
    expect(patch(STREAM_TPI_HASH, 0, u32(0x3FFFF)), "not below the bucket count")
    no_values = patch(STREAM_TPI, 36, u32(0))
    assert read_pdb(no_values).tpi.hash_values == ()


def test_dbi_errors():
    dbi = streams_of()[STREAM_DBI]
    expect(patch(STREAM_DBI, 0, u32(0)), "version signature")
    expect(patch(STREAM_DBI, 24, u32(-1)), "substream sizes")
    expect(patch(STREAM_DBI, 24, u32(len(dbi))), "substream sizes")
    module = 64
    expect(patch(STREAM_DBI, module + 34, u16(200)), "stream 200 does not exist")
    expect(patch(STREAM_DBI, module + 36, u32(3)), "claims 3 symbol bytes")
    expect(patch(STREAM_DBI, module + 36, u32(1 << 20)), "claims")
    expect(patch(STREAM_MODULE, 0, u32(1)), "C13 signature")
    module_size = int.from_bytes(dbi[24:28], "little")
    contributions = 64 + module_size
    expect(patch(STREAM_DBI, contributions, u32(1)), "unknown or misaligned")
    section_map = contributions + int.from_bytes(dbi[28:32], "little")
    expect(patch(STREAM_DBI, section_map, u16(500)), "longer than its substream")
    debug = len(dbi) - 22
    expect(patch(STREAM_DBI, debug + 10, u16(1)), "section header stream is not made of 40-byte")
    no_headers = patch(STREAM_DBI, debug + 10, u16(0xFFFF))
    pdb = read_pdb(no_headers)
    assert pdb.section_headers == () and pdb.publics[0].rva is None and pdb.rva(1, 0) is None
    no_module_stream = patch(STREAM_DBI, module + 34, u16(0xFFFF))
    assert read_pdb(no_module_stream).dbi.modules[0].symbols == ()


def test_v2_contributions_are_read():
    dbi = bytearray(streams_of()[STREAM_DBI])
    module_size = int.from_bytes(dbi[24:28], "little")
    start = 64 + module_size
    size = int.from_bytes(dbi[28:32], "little")
    entries = [dbi[offset:offset + 28] + u32(7) for offset in range(start + 4, start + size, 28)]
    replacement = u32(0xEFFE0000 + 20140516) + b"".join(entries)
    dbi[start:start + size] = replacement
    dbi[28:32] = u32(len(replacement))
    pdb = read_pdb(rebuild(STREAM_DBI, bytes(dbi)))
    assert [item.section for item in pdb.dbi.contributions] == [1, 2, 3]


def test_symbol_record_errors():
    expect(patch(STREAM_SYMBOLS, 0, u16(1)), "too short")
    expect(rebuild(STREAM_DBI, patch_dbi_stream_index(20, 0xFFFF)), "has no symbol record stream")


def patch_dbi_stream_index(offset: int, value: int) -> bytes:
    dbi = bytearray(streams_of()[STREAM_DBI])
    dbi[offset:offset + 2] = u16(value)
    return bytes(dbi)


def _globals() -> bytes:
    return streams_of()[STREAM_GLOBALS]


def test_global_hash_table_errors():
    table = _globals()
    records = int.from_bytes(table[8:12], "little")
    bitmap = 16 + records
    expect(patch(STREAM_GLOBALS, 0, u32(0)), "unknown header")
    expect(patch(STREAM_GLOBALS, 8, u32(records + 4)), "sizes do not fit")
    expect(patch(STREAM_GLOBALS, 16, u32(3)), "not a record start")
    expect(patch(STREAM_GLOBALS, 12, u32(8)), "bitmap is truncated")
    expect(patch(STREAM_GLOBALS, bitmap + 4 * (BITMAP_WORDS - 1), u32(1)), "free-list bucket")
    expect(patch(STREAM_GLOBALS, 12, u32(int.from_bytes(table[12:16], "little") - 4)), "do not match the bitmap")
    first_start = bitmap + 4 * BITMAP_WORDS
    expect(patch(STREAM_GLOBALS, first_start, u32(5)), "not a multiple of 12")
    expect(patch(STREAM_GLOBALS, first_start, u32(12 * 1000)), "not increasing")
    # Swap the first two hash records: a record lands in a bucket that is not its name's.
    first, second = table[16:24], table[24:32]
    swapped = patch(STREAM_GLOBALS, 16, second + first)
    with pytest.raises(ParseError, match="bucket"):
        read_pdb(swapped)


def test_bucket_order_is_checked():
    names = [f"n{index}" for index in range(400)]
    model = PdbModel(GUID, 1, 0x8664, SECTIONS, data=tuple(DataSymbol(name, 0x3000, "int") for name in names),
                     types=(TypeInfo("int", K.SIGNED, 4, "int"),))
    data = write_pdb(model).data
    table = bytearray(streams_of(data)[STREAM_GLOBALS])
    pdb = read_pdb(data)
    records = int.from_bytes(table[8:12], "little")
    bitmap = [int.from_bytes(table[16 + records + 4 * i:20 + records + 4 * i], "little") for i in range(BITMAP_WORDS)]
    buckets = [index for index in range(4096) if bitmap[index // 32] >> (index % 32) & 1]
    starts = [int.from_bytes(table[16 + records + 4 * BITMAP_WORDS + 4 * i:][:4], "little") // 12
              for i in range(len(buckets))]
    sizes = [(starts[i + 1] if i + 1 < len(starts) else records // 8) - starts[i] for i in range(len(starts))]
    position = next(starts[i] for i, size in enumerate(sizes) if size > 1)
    entry = 16 + 8 * position
    table[entry:entry + 16] = table[entry + 8:entry + 16] + table[entry:entry + 8]
    assert pdb.data()
    expect(rebuild(STREAM_GLOBALS, bytes(table), data), "not in name order")


def test_public_stream_errors():
    publics = streams_of()[STREAM_PUBLICS]
    hash_size, map_size = int.from_bytes(publics[:4], "little"), int.from_bytes(publics[4:8], "little")
    expect(rebuild(STREAM_PUBLICS, publics[:20]), "truncated")
    expect(patch(STREAM_PUBLICS, 4, u32(map_size + 3)), "sizes do not fit")
    address_map = 28 + hash_size
    expect(patch(STREAM_PUBLICS, address_map, u32(0x7FFFFFF0)), "list different records")
    first, second = publics[address_map:address_map + 4], publics[address_map + 4:address_map + 8]
    expect(patch(STREAM_PUBLICS, address_map, second + first), "not sorted")
    # Point the public hash table and address map at a global record (not a public symbol).
    globals_offset = int.from_bytes(_globals()[16:20], "little") - 1
    table_start = 28 + 16
    hacked = bytearray(publics)
    original = int.from_bytes(hacked[table_start:table_start + 4], "little") - 1
    hacked[table_start:table_start + 4] = u32(globals_offset + 1)
    for position in range(address_map, address_map + map_size, 4):
        if int.from_bytes(hacked[position:position + 4], "little") == original:
            hacked[position:position + 4] = u32(globals_offset)
    with pytest.raises(ParseError, match="bucket|refers to a|not a public symbol") as info:
        read_pdb(rebuild(STREAM_PUBLICS, bytes(hacked)))
    assert not info.value.internal


def test_address_map_must_point_at_publics():
    publics = bytearray(streams_of()[STREAM_PUBLICS])
    hash_size = int.from_bytes(publics[:4], "little")
    globals_offset = int.from_bytes(_globals()[16:20], "little") - 1
    position = 28 + hash_size
    publics[position:position + 4] = u32(globals_offset)
    expect(rebuild(STREAM_PUBLICS, bytes(publics)), "not a public symbol|list different records")


def test_missing_streams_and_types():
    expect(build_msf([b"", b"x"]), "truncated|stream")
    with pytest.raises(TypeError):
        read_pdb("text")  # type: ignore[arg-type]


def _custom_tpi(records: list[tuple[int, bytes]]) -> reader_module.PdbFile:
    table = TypeTable()
    for kind, payload in records:
        table.add(kind, payload)
    model = PdbModel(GUID, 1, 0x8664, SECTIONS, (Function("f", 0x1000, 4),))
    data = write_pdb(model).data
    return read_pdb(rebuild(STREAM_TPI, table.stream(None), data))


def test_type_helpers_on_odd_records():
    pdb = _custom_tpi([
        (cv.LF_POINTER, u32(0x1000) + u32(cv.PTR_64 | (8 << 13))),  # 0x1000: points at itself
        (cv.LF_VTSHAPE, bytes(2)),  # 0x1001: a leaf the reader does not decode
        (cv.LF_FIELDLIST, cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + u32(0x1002)),  # 0x1002: continues itself
        (cv.LF_STRUCTURE, u16(0) + u16(cv.PROP_FWDREF) + bytes(12) + cv.encode_numeric(0) + b"ghost\x00"),
        (cv.LF_ARRAY, u32(0x1003) + u32(cv.T_UQUAD) + cv.encode_numeric(16) + b"\x00"),  # 0x1004
        (cv.LF_PROCEDURE, u32(cv.T_VOID) + bytes(4) + u32(0x1001)),  # 0x1005: arglist is not an arglist
        (cv.LF_MODIFIER, u32(0x1004) + u16(cv.MOD_VOLATILE)),  # 0x1006
        (cv.LF_ENUM, u16(0) + u16(cv.PROP_FWDREF) + u32(cv.T_UCHAR) + u32(0) + b"e\x00"),  # 0x1007
        (cv.LF_BITFIELD, u32(cv.T_INT4) + bytes((3, 1))),  # 0x1008
        (cv.LF_FIELDLIST, b"\x99\x99"),  # 0x1009: an unknown sub-record: not decoded
    ])
    assert pdb.type_text(0x1000) == "..." + " *" * 33  # cut at the depth limit
    assert pdb.type_text(0x1001) == "<leaf 0x000a>" and pdb.type_text(0x5000) == "<type 0x5000>"
    assert pdb.type_text(0x1009) == "<leaf 0x1203>"
    assert pdb.field_list(0x1002) == [] and pdb.field_list(0x1001) == []
    assert pdb.resolve(0x1003) == 0x1003 and pdb.resolve(0x1001) == 0x1001 and pdb.resolve(0x1000) == 0x1000
    assert pdb.type_size(0x1003) == 0 and pdb.type_size(0x1004) == 16 and pdb.type_size(0x1006) == 16
    assert pdb.type_text(0x1004) == "struct ghost[16 bytes]"
    assert pdb.type_text(0x1005) == "void ()" and pdb.type_size(0x1005) == 0
    assert pdb.type_size(0x1007) == 1 and pdb.type_size(0x1008) == 4 and pdb.type_size(0x1000) == 8
    assert pdb.type_size(cv.T_INT4 | 0x400) == 4 and pdb.type_size(cv.T_INT4 | 0x200) == 0
    assert pdb.type_size(0x5000) == 0
    assert pdb.type_text(0x1006) == "struct ghost[16 bytes] volatile" and pdb.type_text(0x1008) == "int : 3"
    assert pdb.layout("ghost") is None and pdb.find_type("ghost") is None


def test_type_text_budget():
    records = [(cv.LF_ARGLIST, u32(0))]
    for index in range(60):  # each procedure takes the previous one's pointer twice
        previous = 0x1000 + 2 * index
        records.append((cv.LF_ARGLIST, u32(2) + u32(previous) + u32(previous)))
        records.append((cv.LF_PROCEDURE, u32(cv.T_VOID) + bytes(2) + u16(2) + u32(0x1000 + 2 * index + 1)))
    pdb = _custom_tpi(records)
    text = pdb.type_text(0x1000 + 2 * 60)
    assert "..." in text and len(text) < 1_000_000


def heavy_procedures(table: TypeTable, count: int, *, arguments: int = 1024, name_length: int = 4000,
                     pointers: int = 1) -> list[int]:
    """``count`` distinct procedure types of ``arguments`` parameters each: ``pointers`` levels of pointer to a
    structure with a ``name_length``-character name (their return type too)."""
    target = table.add(cv.LF_STRUCTURE, u16(0) + u16(cv.PROP_FWDREF) + bytes(12) + cv.encode_numeric(0)
                       + b"s" * name_length + b"\x00")
    for _ in range(pointers):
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
    streams = streams_of(write_pdb(model).data)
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
    return build_msf(streams)


def count_renderings(monkeypatch) -> list[int]:
    """Count the steps of every type rendering from now on: ``[steps, renderings]``."""
    counts = [0, 0]
    original = reader_module.PdbFile._type_text

    def counting(self, index, depth, budget):
        counts[0] += 1
        counts[1] += depth == 0
        return original(self, index, depth, budget)

    monkeypatch.setattr(reader_module.PdbFile, "_type_text", counting)
    return counts


#: More than the most text one rendering yields: its names, plus a few characters (at most about 50, for an array
#: with a 128-bit size) per step.
ONE_TEXT = reader_module.MAX_TYPE_TEXT_NAMES + 64 * reader_module.MAX_TYPE_TEXT_STEPS


def test_one_type_shared_by_every_symbol_is_rendered_once(monkeypatch):
    """20000 functions, their parameters and 2000 variables all have one crafted type: a procedure type with 1024
    parameters, each a pointer to a structure with a 4000-character name.  Rendering it in full would take over
    4 MB of text per symbol; it is rendered once, within its limits, and every symbol shares that one text."""
    table = TypeTable()
    procedure = heavy_procedures(table, 1)[0]
    pdb = read_pdb(crafted_pdb(table, [procedure] * 20000, [procedure] * 2000))
    counts = count_renderings(monkeypatch)
    functions, data = pdb.functions(), pdb.data()
    assert len(functions) == 20000 and len(data) == 2000
    texts = ([item["type"] for item in functions] + [text for item in functions for _, text in item["params"]]
             + [item["type"] for item in data])
    assert len(texts) == 42000 and len({id(text) for text in texts}) == 1
    text = texts[0]
    name = "s" * 4000
    assert text.startswith(f"struct {name} * (struct {name} *, ") and text.endswith(", struct ... *)")
    assert text.count(name) == reader_module.MAX_TYPE_TEXT_NAMES // 4000 and len(text) <= ONE_TEXT
    assert counts[1] == 1 and counts[0] <= reader_module.MAX_TYPE_TEXT_STEPS
    assert pdb.type_text(procedure) is text and counts[1] == 1


def test_the_type_texts_of_one_file_cost_bounded_work_together(monkeypatch):
    """3000 functions, each with its own crafted procedure type as above: the renderings stop at the file's overall
    allowance (here its characters) instead of producing 3000 texts of the largest size one rendering allows."""
    table = TypeTable()
    procedures = heavy_procedures(table, 3000)
    pdb = read_pdb(crafted_pdb(table, procedures, []))
    records = len(pdb.tpi.records)
    allowed = reader_module.TEXT_CHARS + reader_module.TEXT_CHARS_PER_RECORD * records
    counts = count_renderings(monkeypatch)
    functions = pdb.functions()
    texts = [item["type"] for item in functions] + [text for item in functions for _, text in item["params"]]
    distinct = {id(text): text for text in texts}
    rendered = [text for text in distinct.values() if text != "..."]
    assert len(functions) == 3000 and 0 < len(rendered) <= allowed // 60000 + 1  # each whole text: over 60000
    assert sum(len(text) for text in distinct.values()) <= allowed + ONE_TEXT
    assert sum(1 for item in functions if item["type"] != "...") >= len(rendered) - 1  # the last one is cut
    for item in functions:
        assert item["type"] == "..." or item["params"][0][1] is item["type"]  # shared with the parameter
    assert counts[1] == len(rendered) and counts[0] <= len(rendered) * reader_module.MAX_TYPE_TEXT_STEPS
    assert pdb.type_text(procedures[-1]) == "..." and counts[1] == len(rendered)  # nothing left: no more work
    assert pdb.layout("missing") is None and pdb.type_text(cv.T_INT4) == "int"  # simple types cost nothing


def test_the_overall_allowance_also_bounds_the_steps(monkeypatch):
    """Cheap names, deep parameters: each rendering takes every step it may; the overall steps stop the work."""
    steps = reader_module.MAX_TYPE_TEXT_STEPS
    monkeypatch.setattr(reader_module, "TEXT_STEPS", 4 * steps)
    monkeypatch.setattr(reader_module, "TEXT_STEPS_PER_RECORD", 0)
    table = TypeTable()
    procedures = heavy_procedures(table, 50, name_length=1, pointers=30)
    pdb = read_pdb(crafted_pdb(table, procedures, procedures))
    counts = count_renderings(monkeypatch)
    functions, data = pdb.functions(), pdb.data()
    # Three renderings use every step they may (and are kept), the fourth runs out of the allowance.
    assert counts[1] == 4 and counts[0] <= 4 * steps + 1
    assert sum(1 for item in functions + data if item["type"] != "...") == 2 * 3
    assert sum(1 for item in functions if item["params"][0][1] != "...") == 4


def test_texts_cut_by_the_overall_allowance_are_not_kept(monkeypatch):
    whole = read_pdb(BASE)
    greet = next(entry.fields["type"] for entry, _, _ in whole.procedures() if entry.name == "Greeter::greet")
    assert whole.type_text(greet) == "char const * (char const *)" and whole.type_text(greet) is whole.type_text(greet)
    pdb = read_pdb(BASE)
    point = pdb.find_type("point").index
    monkeypatch.setattr(reader_module, "TEXT_STEPS", 5)
    monkeypatch.setattr(reader_module, "TEXT_STEPS_PER_RECORD", 0)
    assert pdb.type_text(point) == "struct point"  # within what is left: kept
    assert pdb.type_text(greet) == "char const * (...)"  # cut by what was left, so not kept
    assert pdb.type_text(greet) == "..." and pdb.type_text(point) == "struct point"


def test_procedure_refs_with_a_bad_module():
    data = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, (Function("f", 0x1000, 4),))).data
    table = streams_of(data)[STREAM_SYMBOLS]
    symbols = {entry.offset: entry for entry in reader_module._read_symbols(table, 0, "records")}
    offset = next(offset for offset, entry in symbols.items() if entry.kind == cv.S_PROCREF)
    hacked = bytearray(table)
    hacked[offset + 12:offset + 14] = u16(9)  # the module number field
    pdb = read_pdb(rebuild(STREAM_SYMBOLS, bytes(hacked), data))
    assert pdb.procedure_refs() == [{"name": "f", "module": 8, "target": None}]


def test_section_headers_and_rva():
    pdb = read_pdb(BASE)
    assert pdb.rva(1, 4) == 0x1004 and pdb.rva(0, 0) is None and pdb.rva(9, 0) is None
    headers = streams_of()[STREAM_SECTION_HEADERS]
    assert len(headers) == 40 * len(SECTIONS)
    assert ByteReader(headers, 36).u32() == SECTIONS[0].characteristics


def test_cxx_field_list_entries_and_member_functions():
    """Sub-records MSVC writes for C++ classes (the writer itself never does) are decoded or skipped exactly."""
    def entry(kind: int, body: bytes) -> bytes:
        return cv.pad_leaf(kind.to_bytes(2, "little") + body)

    fields = b"".join([
        entry(cv.LF_VBCLASS, u16(3) + u32(0x1001) + u32(0x1002) + cv.encode_numeric(0) + cv.encode_numeric(1)),
        entry(cv.LF_IVBCLASS, u16(3) + u32(0x1001) + u32(0x1002) + cv.encode_numeric(8) + cv.encode_numeric(2)),
        entry(cv.LF_VFUNCTAB, u16(0) + u32(0x1003)),
        entry(cv.LF_STMEMBER, u16(3) + u32(cv.T_INT4) + b"count\x00"),
        entry(cv.LF_METHOD, u16(2) + u32(0x1004) + b"run\x00"),
        entry(cv.LF_ONEMETHOD, u16(3 | (4 << 2)) + u32(0x1005) + u32(8) + b"virt\x00"),  # introducing virtual
        entry(cv.LF_ONEMETHOD, u16(3) + u32(0x1005) + b"plain\x00"),
        entry(cv.LF_NESTTYPE, u16(0) + u32(0x1006) + b"inner\x00"),
        entry(cv.LF_MEMBER, u16(3) + u32(cv.T_INT4) + cv.encode_numeric(4) + b"x\x00"),
    ])
    members = reader_module._decode_type(cv.LF_FIELDLIST, fields)["members"]
    assert [(member.kind, member.name) for member in members] == [
        (cv.LF_VBCLASS, None), (cv.LF_IVBCLASS, None), (cv.LF_VFUNCTAB, None), (cv.LF_STMEMBER, "count"),
        (cv.LF_METHOD, "run"), (cv.LF_ONEMETHOD, "virt"), (cv.LF_ONEMETHOD, "plain"), (cv.LF_NESTTYPE, "inner"),
        (cv.LF_MEMBER, "x")]
    assert members[-1].offset == 4 and members[2].type_index == 0x1003
    method = reader_module._decode_type(cv.LF_MFUNCTION, u32(cv.T_VOID) + u32(0x1001) + u32(0x1002) + bytes(2)
                                        + u16(1) + u32(0x1003) + u32(0))
    assert method["class"] == 0x1001 and method["this"] == 0x1002 and method["count"] == 1
    assert reader_module._decode_type(cv.LF_ARGLIST, u32(5) + u32(0)) is None  # count past the record
    regrel = reader_module._decode_symbol(cv.S_REGREL32, u32(8) + u32(cv.T_INT4) + u16(335) + b"a\x00")
    assert regrel["register"] == 335 and regrel["name"] == "a"
    constant = reader_module._decode_symbol(cv.S_CONSTANT, u32(cv.T_INT4) + cv.encode_numeric(-5) + b"k\x00")
    assert constant["value"] == -5 and constant["name"] == "k"
    assert reader_module._decode_symbol(cv.S_OBJNAME, u32(0) + b"x.obj\x00")["name"] == "x.obj"


def _dbi_parts(dbi: bytes) -> tuple[bytes, list[bytes]]:
    sizes = [int.from_bytes(dbi[offset:offset + 4], "little", signed=True) for offset in range(24, 44, 4)]
    sizes += [int.from_bytes(dbi[52:56], "little", signed=True), int.from_bytes(dbi[48:52], "little", signed=True)]
    parts, position = [], 64
    for size in sizes:
        parts.append(dbi[position:position + size])
        position += size
    return dbi[:64], parts  # module info, contributions, section map, file info, server map, EC, debug header


def _dbi_from(header: bytes, parts: list[bytes]) -> bytes:
    out = bytearray(header)
    for offset, part in zip((24, 28, 32, 36, 40, 52, 48), parts):
        out[offset:offset + 4] = u32(len(part))
    return bytes(out) + b"".join(parts)


def test_modules_sharing_a_stream_and_an_empty_section_map():
    header, parts = _dbi_parts(streams_of()[STREAM_DBI])
    parts[0] = parts[0] * 2  # two module records naming the same symbol stream
    parts[2] = b""  # no section map
    pdb = read_pdb(rebuild(STREAM_DBI, _dbi_from(header, parts)))
    assert len(pdb.dbi.modules) == 2 and pdb.dbi.modules[0].symbols is pdb.dbi.modules[1].symbols
    assert pdb.dbi.section_map == ()
    parts[1] = b""  # no section contributions either
    assert read_pdb(rebuild(STREAM_DBI, _dbi_from(header, parts))).dbi.contributions == ()


def test_symbol_stream_limit(monkeypatch):
    from pdb_export.core import writer

    monkeypatch.setattr(writer, "MAX_SYMBOL_BYTES", 16)
    with pytest.raises(ExportError, match="exceed 4 GiB"):
        write_pdb(sample_model())


# -- the work budget ---------------------------------------------------------------------------------------------

#: Public reader members whose work is a fixed, small amount whatever the file says: they need no budget.
CONSTANT_TIME = {"PdbFile.rva", "PdbFile.type_record", "TypeStream.record", "SymbolEntry.name",
                 "PublicSymbol.is_function"}


def public_members(cls):
    for name, member in vars(cls).items():
        if name.startswith("_"):
            continue
        function = member.fget if isinstance(member, property) else member
        if callable(function):
            yield f"{cls.__name__}.{name}", function


def test_every_public_query_pays_from_the_budget():
    """The inventory: every public query of every reader class is marked as paying from the file's budget, or is
    one of the few that do a fixed amount of work.  A new query without the mark fails here."""
    seen = set()
    for name in reader_module.__all__:
        cls = getattr(reader_module, name)
        if not isinstance(cls, type) or cls is ReadBudget:
            continue
        for qualified, function in public_members(cls):
            seen.add(qualified)
            assert getattr(function, "pays_from_budget", False) != (qualified in CONSTANT_TIME), qualified
    assert CONSTANT_TIME <= seen
    assert {"PdbFile.procedures", "PdbFile.functions", "PdbFile.data", "PdbFile.typedefs", "PdbFile.procedure_refs",
            "PdbFile.find_type", "PdbFile.resolve", "PdbFile.field_list", "PdbFile.layout", "PdbFile.type_size",
            "PdbFile.type_text"} <= seen


def test_a_query_raises_only_parse_error(monkeypatch):
    pdb = read_pdb(BASE)

    def broken(self):
        raise IndexError("a reader bug")

    monkeypatch.setattr(reader_module.PdbFile, "_procedures", broken)
    with pytest.raises(ParseError, match="IndexError: a reader bug") as info:
        pdb.procedures()
    assert info.value.internal


def leave(pdb, **left: int) -> ReadBudget:
    """Shrink the file's budget so that exactly ``left`` of each kind of work remains (0 when not given)."""
    budget = pdb.budget
    for kind in ReadBudget.KINDS:
        budget.allowance[kind] = budget.used[kind] + left.get(kind, 0)
    return budget


def test_the_budget_object():
    budget = ReadBudget(100)
    assert budget.left("steps") == budget.allowance["steps"] and not budget.exhausted
    assert budget.take(steps=2, chars=3, records=4) and budget.used == {"steps": 2, "chars": 3, "records": 4}
    assert not budget.take(records=budget.left("records") + 1) and budget.used["records"] == 4  # all or nothing
    assert budget.grant("chars", 10) == 10 and budget.grant("chars", 1 << 40) == budget.allowance["chars"] - 13
    assert budget.exhausted and budget.grant("chars", 5) == 0
    budget.spend("steps", budget.left("steps") + 7)  # type text pays after the fact and may run past, once
    assert budget.left("steps") == -7 and budget.grant("steps", 1) == 0 and not budget.take(steps=1)
    with pytest.raises(ParseError, match="the widgets exceed the safety budget for this file \\(records\\)"):
        budget.require("records", 1 << 40, "the widgets")
    budget.cut("layout")
    budget.cut("layout")
    assert budget.cuts == ["layout"] and "cuts=['layout']" in repr(budget)


def test_a_file_built_by_hand_gets_a_budget_for_its_size():
    pdb = read_pdb(BASE)
    copy = dataclasses.replace(pdb, budget=None, _cache={})
    assert copy.budget is not pdb.budget and copy.budget.allowance == ReadBudget(len(BASE)).allowance
    assert copy.functions() == pdb.functions()


@pytest.mark.parametrize("kind", ReadBudget.KINDS)
def test_the_parse_pays_from_the_budget(kind, monkeypatch):
    prefix = f"BUDGET_{kind.upper()}"
    monkeypatch.setattr(reader_module, prefix, 0)
    monkeypatch.setattr(reader_module, f"{prefix}_PER_BYTE", 0)
    with pytest.raises(ParseError, match=f"exceed the safety budget for this file \\({kind}\\)") as info:
        read_pdb(BASE)
    assert not info.value.internal


def test_queries_cut_by_the_budget_return_bounded_partial_results():
    """Each query, its budget all but spent: a well-formed partial result, named in ``budget.cuts``, and the same
    answer when asked again (nothing is computed twice)."""
    whole = read_pdb(BASE)
    procedures, functions = whole.procedures(), whole.functions()
    assert len(procedures) == 9 and len(functions) == 9

    pdb = read_pdb(BASE)
    leave(pdb, steps=4, records=100)  # walks four symbol records: the object name, the compiler and two more
    assert len(pdb.procedures()) < 9 and pdb.budget.cuts == ["procedures"]
    assert pdb.procedures() == pdb.procedures()
    pdb = read_pdb(BASE)
    leave(pdb, steps=1000, records=2)
    assert [entry.name for entry, _, _ in pdb.procedures()] == [entry.name for entry, _, _ in procedures[:2]]

    pdb = read_pdb(BASE)
    pdb.procedures()
    leave(pdb, steps=1000)  # not even one function row
    assert pdb.functions() == [] and pdb.budget.cuts == ["functions"]
    pdb = read_pdb(BASE)
    pdb.procedures()
    leave(pdb, steps=1000, records=1)  # one function row, but not its parameters
    assert pdb.functions() == [] and pdb.budget.cuts == ["functions"]
    pdb = read_pdb(BASE)
    pdb.procedures()
    leave(pdb, steps=1000, chars=1000, records=3 + 1)  # "add" and its two parameters, then the next row
    assert [item["name"] for item in pdb.functions()] == ["add"] and "functions" in pdb.budget.cuts

    for query, kind, expected in (("data", "records", 1), ("typedefs", "records", 1),
                                  ("procedure_refs", "records", 1), ("data", "steps", 0)):
        pdb = read_pdb(BASE)
        leave(pdb, steps=1000 if kind == "records" else 0, chars=1000, records=1 if kind == "records" else 100)
        assert len(getattr(pdb, query)()) == expected and pdb.budget.cuts[0] == query, (query, kind)

    pdb = read_pdb(BASE)
    leave(pdb, steps=len(pdb.globals), records=100)  # every global, but not the module's offsets
    assert all(reference["target"] is None for reference in pdb.procedure_refs())
    assert pdb.budget.cuts == ["procedure_refs"]

    pdb = read_pdb(BASE)
    leave(pdb, steps=3)
    assert pdb.find_type("point") is None and pdb.layout("point") is None and pdb.budget.cuts == ["find_type"]

    pdb = read_pdb(BASE)
    point = pdb.find_type("point")
    leave(pdb, steps=1000, chars=1000, records=1)  # the field list's two members do not fit
    assert pdb.field_list(point.fields["field"]) == [] and pdb.budget.cuts == ["field_list"]
    pdb = read_pdb(BASE)
    pdb.field_list(pdb.find_type("point").fields["field"])
    leave(pdb, steps=1000, chars=1000, records=1)  # the layout's first member, not its second
    assert pdb.layout("point")["members"] == [("x", 0, "int", None, None)] and pdb.budget.cuts == ["layout"]
    assert pdb.layout("point")["members"] == [("x", 0, "int", None, None)]  # kept

    pdb = read_pdb(BASE)
    table = next(item["type_index"] for item in whole.data() if item["name"] == "g_table")
    leave(pdb, chars=1000)
    assert pdb.type_size(table) == 0 and pdb.budget.cuts == ["type_size"]
    assert pdb.type_text(table) == "..." and pdb.budget.cuts == ["type_size", "type_text"]
    assert pdb.type_size(cv.T_INT4) == 4 and pdb.type_text(cv.T_INT4) == "int"  # simple types need no budget


def test_type_text_shares_half_the_budget_at_most(monkeypatch):
    pdb = read_pdb(BASE)
    share = pdb._text_budget()
    assert share == [min(reader_module.TEXT_STEPS + reader_module.TEXT_STEPS_PER_RECORD * len(pdb.tpi.records),
                         pdb.budget.allowance["steps"] // 2),
                     min(reader_module.TEXT_CHARS + reader_module.TEXT_CHARS_PER_RECORD * len(pdb.tpi.records),
                         pdb.budget.allowance["chars"] // 2)]
    assert share[1] == pdb.budget.allowance["chars"] // 2  # the default share is larger than half: half it is


def test_module_records_sharing_a_stream_are_parsed_and_walked_once(monkeypatch):
    header, parts = _dbi_parts(streams_of()[STREAM_DBI])
    parts[0] = parts[0] * 500  # 500 module records naming the one symbol stream
    data = rebuild(STREAM_DBI, _dbi_from(header, parts))
    parsed = []
    original = reader_module._read_symbols

    def counting(*args):
        parsed.append(args[2])
        return original(*args)

    monkeypatch.setattr(reader_module, "_read_symbols", counting)
    pdb = read_pdb(data)
    assert len(pdb.dbi.modules) == 500 and len({id(module.symbols) for module in pdb.dbi.modules}) == 1
    assert sum(1 for what in parsed if what.startswith("module")) == 1
    whole = read_pdb(BASE)
    assert pdb.procedures() == whole.procedures()  # each procedure once, under the first module record
    assert [item["name"] for item in pdb.functions()] == [item["name"] for item in whole.functions()]
    assert [reference["target"] for reference in pdb.procedure_refs()] == [
        reference["target"] for reference in whole.procedure_refs()]
    assert pdb.budget.used["steps"] < 2 * whole.budget.used["steps"]


def test_module_records_must_agree_on_a_shared_stream():
    header, parts = _dbi_parts(streams_of()[STREAM_DBI])
    other = bytearray(parts[0])
    size = int.from_bytes(other[36:40], "little")
    other[36:40] = u32(size - 4)
    parts[0] = parts[0] + bytes(other)
    expect(rebuild(STREAM_DBI, _dbi_from(header, parts)), f"gives stream {STREAM_MODULE} {size - 4} symbol bytes")


def test_a_field_list_continued_by_another_kind_of_record():
    member = cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + u16(3) + u32(cv.T_INT4) + cv.encode_numeric(0)
                         + b"m\x00")
    pdb = _custom_tpi([
        (cv.LF_ARGLIST, u32(0)),  # 0x1000
        (cv.LF_FIELDLIST, member + cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + u32(0x1000)),  # 0x1001
    ])
    assert [item.name for item in pdb.field_list(0x1001)] == ["m"] and pdb.field_list(0x1000) == []
    assert pdb.type_text(0x7000) == "<type 0x7000>" and pdb.type_size(0x7000) == 0  # no record: no budget
    assert pdb.budget.cuts == []


def test_a_rendering_and_the_sizes_it_asks_for_do_not_pay_twice():
    """A procedure whose 40 parameters are arrays of 30-deep modifier chains: rendering it asks for each element's
    size on the way.  With little budget left, the rendering and those sizes together stay within the budget, plus
    what one rendering may make past its limits."""
    records: list[tuple[int, bytes]] = []

    def add(kind: int, payload: bytes) -> int:
        records.append((kind, payload))
        return 0x1000 + len(records) - 1

    arrays = []
    for parameter in range(40):
        element = cv.T_INT4
        for level in range(30):  # distinct records: the (unread) bytes after the attributes differ
            element = add(cv.LF_MODIFIER, u32(element) + u16(cv.MOD_CONST) + u16(parameter * 100 + level))
        arrays.append(add(cv.LF_ARRAY, u32(element) + u32(cv.T_UQUAD) + cv.encode_numeric(8) + b"\x00"))
    arglist = add(cv.LF_ARGLIST, u32(len(arrays)) + b"".join(u32(index) for index in arrays))
    procedure = add(cv.LF_PROCEDURE, u32(cv.T_VOID) + bytes(2) + u16(len(arrays)) + u32(arglist))
    whole = _custom_tpi(records)
    assert whole.type_text(procedure) == "void (" + ", ".join(["int" + " const" * 30 + "[2]"] * 40) + ")"
    pdb = _custom_tpi(records)
    assert pdb.type_text(0x1000) == "int const"  # the type text's share is set from the whole allowance
    budget = leave(pdb, steps=600, chars=1 << 20, records=100)
    text = pdb.type_text(procedure)
    assert text.startswith("void (int const") and text.endswith(")") and len(text) < len(whole.type_text(procedure))
    assert budget.used["steps"] <= budget.allowance["steps"] + reader_module.MAX_TYPE_TEXT_DEPTH + 2
    assert "type_text" in budget.cuts


# -- the parse pays as it goes ------------------------------------------------------------------------------------


def _ceiling(monkeypatch, records: int) -> None:
    """Give every file exactly ``records`` of record work (the other kinds stay as they are)."""
    monkeypatch.setattr(reader_module, "BUDGET_RECORDS", records)
    monkeypatch.setattr(reader_module, "BUDGET_RECORDS_PER_BYTE", 0)
    monkeypatch.setattr(reader_module, "BUDGET_RECORDS_CEILING", records)


def _counting(monkeypatch, name: str) -> list[int]:
    """Count the calls of the reader's helper ``name`` (one decoded record, header or field list each)."""
    calls = [0]
    original = getattr(reader_module, name)

    def counted(*args, **kwargs):
        calls[0] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(reader_module, name, counted)
    return calls


#: Enough room for the sample's own records, and much less than the padding each test adds.
HEADROOM = 300


def test_a_symbol_stream_too_large_for_the_budget_stops_before_it_is_decoded(monkeypatch):
    """Tiny records appended to the symbol record stream: the parse decodes at most what the budget pays for (it
    used to decode them all, then raise)."""
    used = read_pdb(BASE).budget.used["records"]
    padding = (u16(2) + u16(0x1234)) * 20000  # 20000 four-byte records of a kind the reader does not decode
    data = rebuild(STREAM_SYMBOLS, streams_of()[STREAM_SYMBOLS] + padding)
    _ceiling(monkeypatch, used + HEADROOM)
    decoded = _counting(monkeypatch, "_decode_symbol")
    with pytest.raises(ParseError, match="the records of the symbol record stream exceed the safety budget") as info:
        read_pdb(data)
    assert not info.value.internal and decoded[0] <= used + HEADROOM


def test_a_module_symbol_stream_too_large_for_the_budget_stops_before_it_is_decoded(monkeypatch):
    used = read_pdb(BASE).budget.used["records"]
    header, parts = _dbi_parts(streams_of()[STREAM_DBI])
    module = bytearray(parts[0])
    symbol_bytes = int.from_bytes(module[36:40], "little")
    padding = (u16(2) + u16(0x1234)) * 20000
    module[36:40] = u32(symbol_bytes + len(padding))
    parts[0] = bytes(module)
    stream = streams_of()[STREAM_MODULE]
    data = rebuild(STREAM_MODULE, stream[:symbol_bytes] + padding + stream[symbol_bytes:],
                   rebuild(STREAM_DBI, _dbi_from(header, parts)))
    assert len(read_pdb(data).dbi.modules[0].symbols) > 20000  # well formed: only the budget stops it
    _ceiling(monkeypatch, used + HEADROOM)
    decoded = _counting(monkeypatch, "_decode_symbol")
    with pytest.raises(ParseError, match="the records of the module .* symbols exceed the safety budget"):
        read_pdb(data)
    assert decoded[0] <= used + HEADROOM


@pytest.mark.parametrize("claimed", ["its own records", "one record"])
def test_a_type_stream_with_more_records_than_its_header_says_stops_at_the_claimed_count(monkeypatch, claimed):
    """20000 four-byte LF_MODIFIER records appended to the TPI body while the header's index range stays as it was (or
    claims one record): only the claimed records are paid for, so no more are decoded before the mismatch raises (it
    used to decode every record, then compare the count)."""
    used = read_pdb(BASE).budget.used["records"]
    stream = bytearray(streams_of()[STREAM_TPI])
    header_size, begin, end, record_bytes = (int.from_bytes(stream[at:at + 4], "little") for at in (4, 8, 12, 16))
    padding = (u16(2) + u16(cv.LF_MODIFIER)) * 20000
    stream[16:20] = u32(record_bytes + len(padding))
    if claimed == "one record":
        end = begin + 1
        stream[12:16] = u32(end)
    body_end = header_size + record_bytes
    data = rebuild(STREAM_TPI, bytes(stream[:body_end]) + padding + bytes(stream[body_end:]))
    _ceiling(monkeypatch, used + HEADROOM)
    decoded = _counting(monkeypatch, "_decode_type")
    with pytest.raises(ParseError, match=f"the TPI stream holds more records than the {end - begin} its header says") \
            as info:
        read_pdb(data)
    assert not info.value.internal
    assert decoded[0] <= end - begin <= used + HEADROOM  # at most what the header's count paid for


@pytest.mark.parametrize("kind", ["field list", "argument list"])
def test_type_records_pay_for_the_members_and_arguments_they_decode(monkeypatch, kind):
    """Type records of 1000 members (or argument types) each: the parse pays for every one as it decodes its record,
    so it stops within one record of the budget (the members used to be decoded, never paid for)."""
    if kind == "field list":
        record = (cv.LF_FIELDLIST, (cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + u32(cv.T_INT4)) * 1000)
    else:
        record = (cv.LF_ARGLIST, u32(1000) + u32(cv.T_INT4) * 1000)
    body = cv.frame_type(*record) * 200  # the same record 200 times (a TypeTable would merge them)
    base = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, (Function("f", 0x1000, 4),))).data
    stream = bytearray(TypeTable().stream(None))
    stream[12:16] = u32(0x1000 + 200)  # the end of the type index range
    stream[16:20] = u32(len(body))  # the size of the records
    data = rebuild(STREAM_TPI, bytes(stream) + body, base)
    whole = read_pdb(data)
    assert len(whole.tpi.records) == 200 and whole.budget.used["records"] > 200 * 1000  # paid in full
    used = read_pdb(base).budget.used["records"]
    _ceiling(monkeypatch, used + 200 + 5000)
    decoded = _counting(monkeypatch, "_decode_type")
    with pytest.raises(ParseError, match="field-list members and argument types exceed the safety budget"):
        read_pdb(data)
    assert decoded[0] <= 5000 // 1000 + 1  # it stops within one record of the budget


def test_section_headers_are_paid_for_before_they_are_decoded(monkeypatch):
    used = read_pdb(BASE).budget.used["records"]
    stream = streams_of()[STREAM_SECTION_HEADERS]
    data = rebuild(STREAM_SECTION_HEADERS, stream * 2000)
    assert len(read_pdb(data).section_headers) == 2000 * (len(stream) // 40)
    _ceiling(monkeypatch, used + HEADROOM)
    made = _counting(monkeypatch, "SectionHeader")
    with pytest.raises(ParseError, match="the section headers exceed the safety budget"):
        read_pdb(data)
    assert made[0] == 0


def test_info_stream_features_are_paid_for_before_they_are_read(monkeypatch):
    used = read_pdb(BASE).budget.used["records"]
    data = rebuild(STREAM_INFO, streams_of()[STREAM_INFO] + u32(20220325) * 20000)
    assert len(read_pdb(data).info.features) > 20000
    _ceiling(monkeypatch, used + HEADROOM)
    reads = [0]

    class CountingReader(ByteReader):
        def u32(self):
            reads[0] += 1
            return super().u32()

    monkeypatch.setattr(reader_module, "ByteReader", CountingReader)
    with pytest.raises(ParseError, match="the PDB info stream entries exceed the safety budget"):
        read_pdb(data)
    assert reads[0] < 1000  # the header and the named streams, not the 20000 feature codes


# -- results cut while a rendering's limits are paid in advance are not kept ----------------------------------------


def _array_of_a_declared_structure() -> reader_module.PdbFile:
    """``struct point[2]``, where the array's element is the structure's forward reference (0x1000) and its definition
    (0x1002, 8 bytes) comes after it."""
    member = cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + u16(3) + u32(cv.T_INT4) + cv.encode_numeric(0)
                         + b"x\x00")
    return _custom_tpi([
        (cv.LF_STRUCTURE, u16(0) + u16(cv.PROP_FWDREF) + bytes(12) + cv.encode_numeric(0) + b"point\x00"),  # 0x1000
        (cv.LF_FIELDLIST, member + member),  # 0x1001
        (cv.LF_STRUCTURE, u16(2) + u16(0) + u32(0x1001) + bytes(8) + cv.encode_numeric(8) + b"point\x00"),  # 0x1002
        (cv.LF_ARRAY, u32(0x1000) + u32(cv.T_UQUAD) + cv.encode_numeric(16) + b"\x00"),  # 0x1003
    ])


@pytest.mark.parametrize("extra", [0, 1])
def test_a_size_cut_while_a_rendering_is_paid_in_advance_is_not_kept(extra):
    """The rendering of ``struct point[2]`` pays its limits in advance and leaves ``extra`` steps for the element's size
    it asks on the way: none (the size is cut) or one (the size is paid, but finding the definition by name is cut).
    The size and the text come out cut, but once the rendering has settled the budget has room again, so they are not
    kept: asked again, they are exact (a kept 0, or a kept empty table of definitions, used to stay for good)."""
    exact = _array_of_a_declared_structure()
    assert exact.type_text(0x1003) == "struct point[2]" and exact.type_size(0x1000) == 8
    pdb = _array_of_a_declared_structure()
    pdb._text_budget()  # the type text's share, set from the whole allowance
    leave(pdb, steps=reader_module.MAX_TYPE_TEXT_STEPS + extra, chars=1 << 20, records=1 << 10)
    assert pdb.type_text(0x1003) == "struct point[16 bytes]"  # the element's size was cut
    assert pdb.budget.cuts == (["type_size"] if not extra else ["find_type"]) and pdb.budget.provisional == 1
    assert pdb.budget.left("steps") > 4000  # settled: what the rendering did not use is back
    assert pdb.type_size(0x1000) == 8 and pdb.find_type("point").index == 0x1002
    assert pdb.type_text(0x1003) == "struct point[2]"
    assert pdb.type_text(0x1003) == "struct point[2]" and pdb.type_size(0x1000) == 8  # now kept


def test_a_query_cut_for_good_is_still_kept():
    """A cut while no rendering is paid in advance is for good (the budget does not grow back): it is kept, so asking
    again costs nothing and gives the same answer."""
    pdb = _array_of_a_declared_structure()
    leave(pdb, chars=1000)
    assert pdb.type_size(0x1000) == 0 and pdb.budget.cuts == ["type_size"] and pdb.budget.provisional == 0
    pdb.budget.allowance["steps"] += 1000
    assert pdb.type_size(0x1000) == 0  # kept
