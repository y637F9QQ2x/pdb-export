"""The DBI stream: header, module record, section contributions, section map and optional debug header."""

from __future__ import annotations

from pdb_export.core.byte_reader import ByteReader
from pdb_export.core.dbi import (
    DBI_BUILD_NUMBER,
    DBI_HEADER_SIZE,
    DEBUG_HEADER_SLOTS,
    DbiModule,
    build_dbi_stream,
    section_map_flags,
)
from pdb_export.core.models import Section


def test_dbi_stream():
    sections = [Section(".text", 0x1000, 0x100, 0x60000020), Section(".data", 0x2000, 0, 0xC0000040)]
    data = build_dbi_stream(age=5, machine=0x8664, sections=sections, module=DbiModule("m", "m.obj", 6, 128),
                            globals_stream=7, publics_stream=8, symbols_stream=9, section_headers_stream=10)
    reader = ByteReader(data)
    assert reader.sint(4) == -1 and reader.u32() == 19990903 and reader.u32() == 5
    assert (reader.u16(), reader.u16(), reader.u16(), reader.u16(), reader.u16()) == (7, DBI_BUILD_NUMBER, 8, 0, 9)
    reader.seek(DBI_HEADER_SIZE - 6)
    assert reader.u16() == 0x8664
    debug = data[-2 * DEBUG_HEADER_SLOTS:]
    assert [int.from_bytes(debug[i:i + 2], "little") for i in range(0, len(debug), 2)][5] == 10
    module = data[DBI_HEADER_SIZE:DBI_HEADER_SIZE + 64]
    assert module[4:6] == (1).to_bytes(2, "little")  # the first contribution: section 1
    assert module[34:36] == (6).to_bytes(2, "little") and module[36:40] == (128).to_bytes(4, "little")
    assert data[DBI_HEADER_SIZE + 64:DBI_HEADER_SIZE + 64 + 8] == b"m\x00m.obj\x00"


def test_section_map_flags():
    assert section_map_flags(0x60000020) == 0x10D  # read, execute, 32-bit address, selector
    assert section_map_flags(0xC0000040) == 0x10B  # read, write
    assert section_map_flags(0x00020000) == 0x100  # a 16-bit section: no 32-bit flag
