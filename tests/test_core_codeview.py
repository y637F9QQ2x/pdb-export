"""CodeView encoding: numeric leaves, names, padding, record framing and simple type names."""

from __future__ import annotations

import pytest

from pdb_export.core import codeview as cv
from pdb_export.core.byte_reader import ByteReader
from pdb_export.core.errors import ExportError, ParseError

BOUNDARIES = [0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 1 << 32, (1 << 64) - 1,
              1 << 64, (1 << 128) - 1, -1, -128, -129, -32768, -32769, -(1 << 31), -(1 << 31) - 1, -(1 << 63),
              -(1 << 63) - 1, -(1 << 127)]


@pytest.mark.parametrize("value", BOUNDARIES)
def test_numeric_leaf_round_trip(value):
    encoded = cv.encode_numeric(value)
    reader = ByteReader(encoded)
    assert cv.read_numeric(reader) == value and reader.at_end


def test_numeric_leaf_forms():
    assert cv.encode_numeric(5) == b"\x05\x00"
    assert cv.encode_numeric(0x8000) == b"\x02\x80\x00\x80"  # LF_USHORT
    assert cv.encode_numeric(0x10000) == b"\x04\x80\x00\x00\x01\x00"  # LF_ULONG
    assert cv.encode_numeric(-3) == b"\x00\x80\xfd"  # LF_CHAR
    assert cv.encode_numeric(-300)[:2] == b"\x01\x80"  # LF_SHORT
    assert cv.encode_numeric(-70000)[:2] == b"\x03\x80"  # LF_LONG
    assert cv.encode_numeric(-(1 << 40))[:2] == b"\x09\x80"  # LF_QUADWORD
    assert cv.encode_numeric(1 << 40)[:2] == b"\x0a\x80"  # LF_UQUADWORD
    assert cv.encode_numeric(1 << 100)[:2] == b"\x18\x80"  # LF_UOCTWORD
    assert cv.encode_numeric(-(1 << 100))[:2] == b"\x17\x80"  # LF_OCTWORD


def test_numeric_leaf_errors():
    for value in (1 << 128, -(1 << 127) - 1):
        with pytest.raises(ExportError, match="does not fit"):
            cv.encode_numeric(value)
    for value in (True, 1.5, "1"):
        with pytest.raises(ExportError, match="must be an integer"):
            cv.encode_numeric(value)  # type: ignore[arg-type]
    with pytest.raises(ParseError, match="unsupported numeric leaf 0x8005"):
        cv.read_numeric(ByteReader(b"\x05\x80" + bytes(4)))
    with pytest.raises(ParseError):
        cv.read_numeric(ByteReader(b"\x04\x80\x01"))  # truncated LF_ULONG


def test_names():
    assert cv.encode_name("main", 10) == (b"main\x00", False)
    assert cv.encode_name("abcdef", 3) == (b"abc\x00", True)
    # A cut never splits a UTF-8 sequence.
    assert cv.encode_name("\u00e9\u00e9", 3) == ("\u00e9".encode() + b"\x00", True)
    assert cv.encode_name("x", -1) == (b"\x00", True)
    assert cv.decode_name(ByteReader(b"ok\x00rest")) == "ok"
    assert cv.decode_name(ByteReader(b"bad\xff\x00")) == "bad\ufffd"


def test_padding():
    assert cv.pad_leaf(b"\x01\x02\x03\x04") == b"\x01\x02\x03\x04"
    assert cv.pad_leaf(b"\x01") == b"\x01\xf3\xf2\xf1"
    assert cv.pad_leaf(b"\x01\x02", base=2) == b"\x01\x02"
    assert cv.pad_leaf(b"\x01", base=2) == b"\x01\xf1"


def test_record_framing():
    record = cv.frame_type(cv.LF_MODIFIER, bytes(6))
    assert record[:4] == b"\x0a\x00\x01\x10" and len(record) == 12 and record[-2:] == b"\xf2\xf1"
    symbol = cv.frame_symbol(cv.S_UDT, b"\x74\x00\x00\x00ab\x00")
    assert len(symbol) % 4 == 0 and symbol[:2] == (len(symbol) - 2).to_bytes(2, "little")
    assert symbol[-1:] == b"\x00"
    assert cv.frame_symbol(cv.S_END, b"") == b"\x02\x00\x06\x00"
    with pytest.raises(ExportError, match="type record"):
        cv.frame_type(cv.LF_FIELDLIST, bytes(cv.MAX_RECORD_LENGTH))
    with pytest.raises(ExportError, match="symbol record"):
        cv.frame_symbol(cv.S_PUB32, bytes(cv.MAX_RECORD_LENGTH))


def test_simple_type_names():
    assert cv.simple_type_name(cv.T_INT4) == "int"
    assert cv.simple_type_name(cv.T_RCHAR | 0x600) == "char *"
    assert cv.simple_type_name(cv.T_VOID | 0x400) == "void *"
    assert cv.simple_type_name(cv.T_NOTYPE) == "<no type>"
    assert cv.simple_type_name(0x0200 | cv.T_INT4) is None  # a far pointer mode
    assert cv.simple_type_name(0x00FF) is None
    assert cv.simple_type_name(0x1000) is None and cv.simple_type_name(-1) is None
    assert all(cv.SIMPLE_TYPES[index][1] >= 0 for index in cv.SIMPLE_TYPES)
