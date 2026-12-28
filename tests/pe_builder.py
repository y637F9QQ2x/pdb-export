"""Hand-built PE images for the tests, laid out from the PE/COFF format description.

Layout: DOS header (``e_lfanew`` = 0x80), PE signature and COFF header at
0x80, the optional header at 0x98, one ``.rdata`` section header after it,
the debug directory at file offset 0x210 (RVA 0x2010) and the CodeView
record at 0x300.  Nothing here is copied from a real binary.
"""

from __future__ import annotations

import struct
import uuid

#: A made-up GUID {01234567-89AB-CDEF-0011-223344556677}.
GUID = uuid.UUID("01234567-89ab-cdef-0011-223344556677")
PDB_PATH = b"D:\\work\\demo\\demo.pdb"
RECORD_OFFSET = 0x300


def build_pe(*, plus: bool = True, machine: int = 0x8664, age: int = 1, signature: bytes = b"RSDS",
             debug_type: int = 2, with_debug: bool = True, directories: int = 16, section_hit: bool = True,
             pdb_path: bytes = PDB_PATH, terminator: bool = True, data_size: int | None = None,
             debug_entries: list[tuple[int, int, int]] | None = None) -> bytes:
    """A minimal PE image; ``debug_entries`` replaces the single CodeView entry by ``(type, size, pointer)`` rows."""
    record = signature + GUID.bytes_le + struct.pack("<I", age) + pdb_path + (b"\x00" if terminator else b"")
    data = bytearray(max(0x400, RECORD_OFFSET + len(record) + 0x10))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    optional_size = (112 if plus else 96) + directories * 8
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 1, 0, 0, 0, optional_size, 0x22)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B if plus else 0x10B)
    count_offset = optional + (108 if plus else 92)
    struct.pack_into("<I", data, count_offset, directories)
    rows = debug_entries if debug_entries is not None else [
        (debug_type, len(record) if data_size is None else data_size, RECORD_OFFSET)]
    if with_debug and directories > 6:
        struct.pack_into("<II", data, count_offset + 4 + 6 * 8, 0x2010, 28 * len(rows))
    table = optional + optional_size
    data[table:table + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", data, table + 8, 0x100, 0x2000 if section_hit else 0x9000, 0x100, 0x200)
    for index, (entry_type, size, pointer) in enumerate(rows):
        struct.pack_into("<IIHHIIII", data, 0x210 + 28 * index, 0, 0, 0, 0, entry_type, size, 0x2100, pointer)
    data[RECORD_OFFSET:RECORD_OFFSET + len(record)] = record
    return bytes(data)


#: Image layout of :func:`build_image`: name, RVA, virtual size, raw size, file offset, characteristics.
IMAGE_SECTIONS = (
    (b".text", 0x1000, 0x180, 0x200, 0x400, 0x60000020),
    (b".rdata", 0x2000, 0x100, 0x200, 0x600, 0x40000040),
    (b".data", 0x3000, 0x80, 0x200, 0x800, 0xC0000040),
    (b".bss", 0x4000, 0, 0x200, 0, 0xC0000080),
)
DEBUG_RVA = 0x2000
RSDS_RVA = 0x2020


def build_image(*, plus: bool = True, machine: int = 0x8664, age: int = 1, guid: uuid.UUID = GUID,
                pdb_path: bytes = b"C:\\build\\app.pdb", image_base: int = 0x140000000,
                timestamp: int = 0x5F000000, with_codeview: bool = True) -> bytes:
    """A structurally complete PE image with .text, .rdata, .data and an uninitialised .bss section.

    The debug directory (RVA 0x2000) holds one CodeView entry whose RSDS
    record is at RVA 0x2020; ``.bss`` has a raw size but no virtual size, as
    some linkers write it.  The file is 0xA00 bytes; nothing is copied from a
    real binary.
    """
    data = bytearray(0xA00)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    optional_size = (112 if plus else 96) + 16 * 8
    struct.pack_into("<HHIIIHH", data, 0x84, machine, len(IMAGE_SECTIONS), timestamp, 0, 0, optional_size,
                     0x22 if plus else 0x102)
    optional = 0x98
    struct.pack_into("<HBBIIIII", data, optional, 0x20B if plus else 0x10B, 14, 0, 0x200, 0x400, 0, 0x1000, 0x1000)
    if plus:
        struct.pack_into("<Q", data, optional + 24, image_base)
    else:
        struct.pack_into("<II", data, optional + 24, 0x2000, image_base)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)  # section and file alignment
    struct.pack_into("<HHHHHH", data, optional + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", data, optional + 56, 0x5000, 0x400, 0, 3)  # image size, headers, checksum, subsystem
    count_offset = optional + (108 if plus else 92)
    struct.pack_into("<I", data, count_offset, 16)
    if with_codeview:
        struct.pack_into("<II", data, count_offset + 4 + 6 * 8, DEBUG_RVA, 28)
    table = optional + optional_size
    for index, (name, rva, virtual_size, raw_size, raw_offset, characteristics) in enumerate(IMAGE_SECTIONS):
        struct.pack_into("<8sIIIIIIHHI", data, table + 40 * index, name, virtual_size, rva, raw_size, raw_offset,
                         0, 0, 0, 0, characteristics)
    record = b"RSDS" + guid.bytes_le + struct.pack("<I", age) + pdb_path + b"\x00"
    rdata = 0x600
    struct.pack_into("<IIHHIIII", data, rdata, 0, timestamp, 0, 0, 2, len(record), RSDS_RVA, rdata + 0x20)
    data[rdata + 0x20:rdata + 0x20 + len(record)] = record
    data[0x400] = 0xC3  # ret
    return bytes(data)
