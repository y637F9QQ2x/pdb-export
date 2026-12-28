"""Symbol records: public, global, procedure reference and typedef records, and the module symbol stream."""

from __future__ import annotations

import pytest

from pdb_export.core import codeview as cv
from pdb_export.core.errors import ParseError
from pdb_export.core.reader import _decode_symbol, _read_symbols
from pdb_export.core.symbols import (
    PARAM_WITHOUT_LOCATION,
    ProcInput,
    build_module_symbols,
    data_record,
    machine_cpu,
    procref_record,
    public_record,
    udt_record,
)


def test_public_record_layout():
    record, cut = public_record("main", 1, 0x10, function=True)
    assert not cut and record.name == b"main" and (record.segment, record.offset) == (1, 0x10)
    data = record.data
    assert data[:4] == (len(data) - 2).to_bytes(2, "little") + cv.S_PUB32.to_bytes(2, "little")
    assert data[4:8] == cv.PUBLIC_FUNCTION.to_bytes(4, "little") and data[8:12] == (0x10).to_bytes(4, "little")
    assert data[12:14] == (1).to_bytes(2, "little") and data[14:19] == b"main\x00" and len(data) % 4 == 0
    assert _decode_symbol(cv.S_PUB32, data[4:])["flags"] == cv.PUBLIC_FUNCTION
    assert public_record("var", 2, 0, function=False)[0].data[4:8] == bytes(4)
    record, cut = public_record("x" * 5000, 1, 0, function=False)
    assert cut and len(record.name) == 4000


def test_global_records():
    record, _ = data_record("g", cv.T_INT4, 3, 8, local=False)
    fields = _decode_symbol(cv.S_GDATA32, record.data[4:])
    assert record.data[2:4] == cv.S_GDATA32.to_bytes(2, "little")
    assert (fields["type"], fields["segment"], fields["offset"], fields["name"]) == (cv.T_INT4, 3, 8, "g")
    assert data_record("s", 0, 1, 0, local=True)[0].data[2:4] == cv.S_LDATA32.to_bytes(2, "little")
    record, _ = procref_record("f", 0, 0x40, local=False)
    fields = _decode_symbol(cv.S_PROCREF, record.data[4:])
    assert (fields["module"], fields["symbol_offset"], fields["name"]) == (1, 0x40, "f")  # module numbers are 1-based
    assert procref_record("f", 2, 0, local=True)[0].data[2:4] == cv.S_LPROCREF.to_bytes(2, "little")
    record, _ = udt_record("point", 0x1005)
    assert _decode_symbol(cv.S_UDT, record.data[4:]) == {"type": 0x1005, "raw_name": b"point", "name": "point"}


def test_module_symbols():
    procedures = [ProcInput("first", 1, 0, 0x10, 0x1001, params=(("a", cv.T_INT4), ("b", cv.T_INT4))),
                  ProcInput("second", 1, 0x10, 0x20, 0, local=True, noreturn=True),
                  ProcInput("n" * 5000, 1, 0x30, 4, 0, params=(("p" * 5000, cv.T_INT4),))]
    records, offsets, cut = build_module_symbols(procedures, "module.obj", machine_cpu(0x8664))
    assert cut == 2
    entries = _read_symbols(bytes(4) + records, 4, "module")
    by_offset = {entry.offset: entry for entry in entries}
    assert entries[0].kind == cv.S_OBJNAME and entries[0].fields["name"] == "module.obj"
    assert entries[1].kind == cv.S_COMPILE3 and entries[1].payload[4:6] == cv.CV_CPU_X64.to_bytes(2, "little")
    first = by_offset[offsets[0]]
    assert first.kind == cv.S_GPROC32 and first.fields["type"] == 0x1001 and first.fields["length"] == 0x10
    params = [entry for entry in entries if offsets[0] < entry.offset < first.fields["end"]]
    assert [(entry.kind, entry.fields["name"], entry.fields["flags"]) for entry in params] == [
        (cv.S_LOCAL, "a", PARAM_WITHOUT_LOCATION), (cv.S_LOCAL, "b", PARAM_WITHOUT_LOCATION)]
    assert by_offset[first.fields["end"]].kind == cv.S_END
    second = by_offset[offsets[1]]
    assert second.kind == cv.S_LPROC32 and second.fields["flags"] == cv.PROC_NEVER_RETURNS
    assert by_offset[second.fields["end"]].kind == cv.S_END
    third = by_offset[offsets[2]]
    assert by_offset[third.fields["end"]].kind == cv.S_END and len(third.fields["name"]) == 4000
    assert [machine_cpu(value) for value in (0x14C, 0x8664, 0xAA64, 0xA641, 0x1C4, 0x1234)] == [
        cv.CV_CPU_INTEL_80386, cv.CV_CPU_X64, cv.CV_CPU_ARM64, cv.CV_CPU_ARM64, cv.CV_CPU_ARMNT, cv.CV_CPU_X64]


def test_symbol_reader_errors():
    with pytest.raises(ParseError, match="too short"):
        _read_symbols(b"\x01\x00\x00\x00", 0, "records")
    assert _decode_symbol(0x9999, b"") is None
    assert _decode_symbol(cv.S_PUB32, b"\x00") is None  # truncated: not decoded
    assert _decode_symbol(cv.S_CONSTANT, (0x74).to_bytes(4, "little") + b"\x05\x80") is None
