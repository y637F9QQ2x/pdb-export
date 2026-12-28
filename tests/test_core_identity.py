"""PE identity: machine, optional-header kind and the CodeView RSDS GUID, age and PDB path (hand-built files)."""

from __future__ import annotations

import random
import struct
import uuid

import pytest
from pe_builder import GUID, PDB_PATH, RECORD_OFFSET, build_image, build_pe

from pdb_export.core import identity as identity_module
from pdb_export.core.errors import ParseError
from pdb_export.core.identity import CodeViewInfo, PeIdentity, read_pe_identity, read_pe_image

SEED = 42


def reader(data: bytes):
    return lambda offset, length: data[offset:offset + length]


def identify(data: bytes, sized: bool = True):
    return read_pe_identity(reader(data), len(data) if sized else None)


@pytest.mark.parametrize("plus", [True, False])
@pytest.mark.parametrize("sized", [True, False])
def test_codeview_record(plus, sized):
    result = identify(build_pe(plus=plus, machine=0x8664 if plus else 0x14C, age=3), sized)
    assert result == PeIdentity(0x8664 if plus else 0x14C, plus, CodeViewInfo(GUID, 3, "D:\\work\\demo\\demo.pdb"))
    codeview = result.codeview
    assert codeview.guid_bytes == GUID.bytes_le == bytes.fromhex("67452301ab89efcd0011223344556677")
    assert codeview.pdb_name == "demo.pdb"
    assert codeview.symbol_store_key == "0123456789ABCDEF00112233445566773"  # GUID digits, then the age in hex


def test_codeview_names_and_keys():
    info = CodeViewInfo(uuid.UUID(int=0), 0x1A, "out/app.pdb")
    assert info.pdb_name == "app.pdb" and info.symbol_store_key == "0" * 32 + "1A"
    assert CodeViewInfo(GUID, 1, "plain.pdb").pdb_name == "plain.pdb"
    assert CodeViewInfo(GUID, 1, "").pdb_name == ""


def test_pdb_path_forms():
    assert identify(build_pe(pdb_path=b"")).codeview.pdb_path == ""
    utf8 = "C\u00e9sar.pdb".encode("utf-8")
    assert identify(build_pe(pdb_path=utf8)).codeview.pdb_path == "C\u00e9sar.pdb"
    assert identify(build_pe(pdb_path=b"bad\xff.pdb")).codeview.pdb_path == "bad\ufffd.pdb"
    # A record whose size leaves out the terminator still yields the whole path.
    assert identify(build_pe(terminator=False)).codeview.pdb_path == PDB_PATH.decode()
    # Bytes after the terminator inside the record are ignored.
    padded = build_pe(data_size=24 + len(PDB_PATH) + 8)
    assert identify(padded).codeview.pdb_path == PDB_PATH.decode()


def test_overlong_pdb_path(monkeypatch):
    monkeypatch.setattr(identity_module, "MAX_PDB_PATH", 8)
    with pytest.raises(ParseError, match="PDB path is longer than 8 bytes") as info:
        identify(build_pe())
    assert info.value.offset == RECORD_OFFSET + 24 and not info.value.internal
    assert identify(build_pe(pdb_path=b"a.pdb")).codeview.pdb_path == "a.pdb"  # within the cap


def test_record_past_the_end_of_the_file():
    data = build_pe(data_size=0x10000)
    with pytest.raises(ParseError, match="CodeView record extends past the end of the file"):
        identify(data)
    with pytest.raises(ParseError, match="CodeView record is truncated"):
        identify(data, sized=False)


@pytest.mark.parametrize(
    "kwargs",
    [{"signature": b"NB10"}, {"debug_type": 13}, {"with_debug": False}, {"directories": 4}, {"directories": 6},
     {"section_hit": False}, {"data_size": 23}],
)
def test_pe_without_a_usable_codeview_record(kwargs):
    result = identify(build_pe(**kwargs))
    assert result == PeIdentity(0x8664, True) and result.codeview is None


def test_codeview_entry_after_other_debug_entries():
    entries = [(13, 0x40, 0x380), (2, 10, 0x380), (2, 0x40, 0x380), (2, 24 + len(PDB_PATH) + 1, RECORD_OFFSET)]
    data = bytearray(build_pe(debug_entries=entries))
    data[0x380:0x384] = b"NB10"
    assert identify(bytes(data)).codeview == CodeViewInfo(GUID, 1, PDB_PATH.decode())


def test_debug_entry_count_is_capped(monkeypatch):
    monkeypatch.setattr(identity_module, "MAX_DEBUG_ENTRIES", 1)
    entries = [(13, 0x40, 0x380), (2, 24 + len(PDB_PATH) + 1, RECORD_OFFSET)]
    assert identify(build_pe(debug_entries=entries)).codeview is None


def test_not_a_pe_image():
    assert identify(b"") is None
    assert identify(b"MZ" + bytes(10)) is None
    assert identify(b"MZ" + bytes(10), sized=False) is None  # truncated DOS header, size unknown
    assert identify(b"\x7fELF" + bytes(200)) is None
    not_pe = bytearray(build_pe())
    not_pe[0x80:0x84] = b"NE\x00\x00"
    assert identify(bytes(not_pe)) is None
    dos_only = bytearray(build_pe())
    struct.pack_into("<I", dos_only, 0x3C, 0xFFFFFF00)  # e_lfanew past the end of the file
    assert identify(bytes(dos_only)) is None
    assert identify(bytes(dos_only), sized=False) is None


def test_malformed_pe_headers():
    short = bytearray(build_pe())
    struct.pack_into("<H", short, 0x94, 50)  # optional header too short for the debug directory
    assert identify(bytes(short)) == PeIdentity(0x8664, True)
    bad_magic = bytearray(build_pe())
    struct.pack_into("<H", bad_magic, 0x98, 0x1234)
    with pytest.raises(ParseError, match="optional header magic"):
        identify(bytes(bad_magic))
    many = bytearray(build_pe())
    struct.pack_into("<H", many, 0x86, 1000)
    with pytest.raises(ParseError, match="section table"):
        identify(bytes(many))
    tiny = bytearray(build_pe())
    struct.pack_into("<H", tiny, 0x94, 1)
    with pytest.raises(ParseError, match="optional header"):
        identify(bytes(tiny))
    few = bytearray(build_pe())
    struct.pack_into("<I", few, 0x98 + 108, 6)  # NumberOfRvaAndSizes stops before the debug directory
    assert identify(bytes(few)) == PeIdentity(0x8664, True)
    zero_rva = bytearray(build_pe())
    struct.pack_into("<I", zero_rva, 0x98 + 112 + 6 * 8, 0)
    assert identify(bytes(zero_rva)).codeview is None


def test_reads_are_capped(monkeypatch):
    monkeypatch.setattr(identity_module, "MAX_READ", 32)
    with pytest.raises(ParseError, match="too large"):
        identify(build_pe())


def test_callback_problems():
    def failing(offset, length):
        raise OSError("device gone")

    with pytest.raises(ParseError, match="cannot read DOS header: OSError"):
        read_pe_identity(failing)
    data = build_pe()

    def failing_later(offset, length):
        if offset >= 0x80:
            raise OSError("device gone")
        return data[offset:offset + length]

    with pytest.raises(ParseError, match="cannot read PE header: OSError"):
        read_pe_identity(failing_later)

    def parse_error_later(offset, length):
        if offset >= 0x80:
            raise ParseError("from the callback")
        return data[offset:offset + length]

    with pytest.raises(ParseError, match="from the callback"):
        read_pe_identity(parse_error_later)
    assert read_pe_identity(lambda offset, length: None) is None  # type: ignore[arg-type, return-value]
    with pytest.raises(TypeError):
        read_pe_identity(data)  # type: ignore[arg-type]
    for size in (-1, True, 1.5):
        with pytest.raises(TypeError):
            read_pe_identity(reader(data), size)  # type: ignore[arg-type]


def test_fuzz_identity_parser():
    rng = random.Random(SEED)
    seeds = [build_pe(), build_pe(plus=False), build_pe(terminator=False),
             build_pe(debug_entries=[(13, 0x40, 0x380), (2, 24 + len(PDB_PATH) + 1, RECORD_OFFSET)])]
    recognised = 0
    for _ in range(3000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            if not data:
                break
            position = rng.randrange(len(data))
            choice = rng.randrange(4)
            if choice == 0:
                data[position] = rng.randrange(256)
            elif choice == 1:
                width = rng.choice((2, 4, 8))
                value = rng.choice((0, 1, 0xFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF, rng.randrange(1 << 32)))
                data[position:position + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
            elif choice == 2:
                del data[position:]
            else:
                data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        sized = rng.random() < 0.8
        try:
            result = identify(bytes(data), sized)
        except ParseError as exc:
            assert not exc.internal, exc
            continue
        if result is not None:
            recognised += 1
            if result.codeview is not None:
                assert len(result.codeview.pdb_path) <= identity_module.MAX_PDB_PATH
    assert recognised > 300


# -- read_pe_image: image base, time stamp and section headers ---------------------------------------------


def image_of(data: bytes, sized: bool = True):
    return read_pe_image(reader(data), len(data) if sized else None)


@pytest.mark.parametrize("plus", [True, False])
def test_pe_image_layout(plus):
    data = build_image(plus=plus, machine=0x8664 if plus else 0x14C, image_base=0x140000000 if plus else 0x400000,
                       timestamp=0x12345678)
    image = image_of(data)
    assert image.identity.codeview.pdb_path == "C:\\build\\app.pdb"
    assert image.image_base == (0x140000000 if plus else 0x400000) and image.timestamp == 0x12345678
    assert [section.name for section in image.sections] == [".text", ".rdata", ".data", ".bss"]
    text = image.sections[0]
    assert (text.virtual_address, text.virtual_size, text.raw_size, text.characteristics) == (
        0x1000, 0x180, 0x200, 0x60000020)
    assert text.size == 0x180 and image.sections[3].size == 0x200  # .bss: no virtual size, so the raw size
    assert all(len(section.header) == 40 for section in image.sections)
    assert image.sections[1].header[:6] == b".rdata"


def test_pe_image_without_codeview_and_not_pe():
    image = image_of(build_image(with_codeview=False))
    assert image.identity.codeview is None and len(image.sections) == 4
    assert image_of(b"\x7fELF" + bytes(100)) is None
    assert image_of(build_pe()).sections[0].name == ".rdata"


def test_pe_image_short_optional_header_and_truncated_table():
    short = bytearray(build_pe())
    struct.pack_into("<H", short, 0x94, 20)  # optional header too short for the image base
    assert image_of(bytes(short)).image_base == 0
    truncated = build_image()[:0x1B0]  # the section table is cut off
    with pytest.raises(ParseError, match="section table"):
        image_of(truncated)
    with pytest.raises(ParseError):
        image_of(truncated, sized=False)
