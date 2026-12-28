"""The DBI (debug information) stream: modules, section contributions, the section map and stream numbers.

Layout (as documented by the LLVM project, "The PDB DBI Stream"): a 64-byte
header that names the global, public and symbol record streams and the size
of each substream, then the substreams in this order: module information,
section contributions, section map, file information, type server map, EC
information and the optional debug header (an array of stream numbers whose
slot 5 names the stream holding a copy of the image's section headers).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .models import Section

__all__ = [
    "DBI_HEADER_SIZE",
    "DBI_VERSION_V70",
    "DEBUG_HEADER_SLOTS",
    "MODULE_INFO_SIZE",
    "SECTION_CONTRIBUTION_SIZE",
    "SECTION_CONTRIBUTION_VER60",
    "SECTION_MAP_ENTRY_SIZE",
    "SLOT_SECTION_HEADERS",
    "DbiModule",
    "build_dbi_stream",
    "section_map_flags",
]

DBI_HEADER_SIZE = 64
DBI_VERSION_V70 = 19990903
#: ``BuildNumber``: new version format (bit 15), linker 14.11, as LLVM's linker writes it.
DBI_BUILD_NUMBER = 0x8000 | (14 << 8) | 11
SECTION_CONTRIBUTION_VER60 = 0xEFFE0000 + 19970605
SECTION_CONTRIBUTION_SIZE = 28
MODULE_INFO_SIZE = 64
SECTION_MAP_ENTRY_SIZE = 20
#: Slots of the optional debug header (FPO, exception, fixup, OMAP to/from source, section headers, token map,
#: xdata, pdata, new FPO, original section headers).
DEBUG_HEADER_SLOTS = 11
SLOT_SECTION_HEADERS = 5
_NO_STREAM = 0xFFFF

IMAGE_SCN_MEM_16BIT = 0x00020000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
#: Section map flags (``OMFSegDescFlags``).
SEG_READ = 0x0001
SEG_WRITE = 0x0002
SEG_EXECUTE = 0x0004
SEG_ADDRESS_IS_32BIT = 0x0008
SEG_IS_SELECTOR = 0x0100
SEG_IS_ABSOLUTE = 0x0200


@dataclass(frozen=True)
class DbiModule:
    """One module record: its names, symbol stream and the size of its symbol records."""

    name: str
    object_name: str
    stream: int
    symbol_bytes: int


def section_map_flags(characteristics: int) -> int:
    """Section map flags for a section's characteristics (LLVM ``toSecMapFlags``)."""
    flags = SEG_IS_SELECTOR
    if characteristics & IMAGE_SCN_MEM_READ:
        flags |= SEG_READ
    if characteristics & IMAGE_SCN_MEM_WRITE:
        flags |= SEG_WRITE
    if characteristics & IMAGE_SCN_MEM_EXECUTE:
        flags |= SEG_EXECUTE
    if not characteristics & IMAGE_SCN_MEM_16BIT:
        flags |= SEG_ADDRESS_IS_32BIT
    return flags


def _contribution(section: int, offset: int, size: int, characteristics: int, module: int) -> bytes:
    return (section.to_bytes(2, "little") + bytes(2) + offset.to_bytes(4, "little") + size.to_bytes(4, "little")
            + characteristics.to_bytes(4, "little") + module.to_bytes(2, "little") + bytes(2) + bytes(8))


def _align4(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


def build_dbi_stream(*, age: int, machine: int, sections: Sequence[Section], module: DbiModule,
                     globals_stream: int, publics_stream: int, symbols_stream: int,
                     section_headers_stream: int) -> bytes:
    """The DBI stream for a PDB with one module that every section's contribution belongs to."""
    contributions = [_contribution(number, 0, section.virtual_size, section.characteristics, 0)
                     for number, section in enumerate(sections, 1) if section.virtual_size]
    first = contributions[0] if contributions else _contribution(_NO_STREAM, 0, 0, 0, 0)
    module_info = (bytes(4) + first + bytes(2) + module.stream.to_bytes(2, "little")
                   + module.symbol_bytes.to_bytes(4, "little") + bytes(4) + bytes(4) + bytes(2) + bytes(2)
                   + bytes(4) + bytes(4) + bytes(4))
    assert len(module_info) == MODULE_INFO_SIZE
    module_info += module.name.encode("utf-8") + b"\x00" + module.object_name.encode("utf-8") + b"\x00"
    module_info = _align4(module_info)
    contribution_data = SECTION_CONTRIBUTION_VER60.to_bytes(4, "little") + b"".join(contributions)
    entries = []
    for number, section in enumerate(sections, 1):
        entries.append(section_map_flags(section.characteristics).to_bytes(2, "little") + bytes(4)
                       + number.to_bytes(2, "little") + _NO_STREAM.to_bytes(2, "little")
                       + _NO_STREAM.to_bytes(2, "little") + bytes(4) + section.virtual_size.to_bytes(4, "little"))
    entries.append((SEG_ADDRESS_IS_32BIT | SEG_IS_ABSOLUTE).to_bytes(2, "little") + bytes(4)
                   + (len(sections) + 1).to_bytes(2, "little") + _NO_STREAM.to_bytes(2, "little")
                   + _NO_STREAM.to_bytes(2, "little") + bytes(4) + (0xFFFFFFFF).to_bytes(4, "little"))
    section_map = (len(entries).to_bytes(2, "little") + len(entries).to_bytes(2, "little") + b"".join(entries))
    # File information: one module with no source files (module index 0, file count 0).
    file_info = _align4((1).to_bytes(2, "little") + bytes(2) + bytes(2) + bytes(2))
    debug_header = [_NO_STREAM] * DEBUG_HEADER_SLOTS
    debug_header[SLOT_SECTION_HEADERS] = section_headers_stream
    debug_data = b"".join(slot.to_bytes(2, "little") for slot in debug_header)
    header = ((-1).to_bytes(4, "little", signed=True) + DBI_VERSION_V70.to_bytes(4, "little")
              + age.to_bytes(4, "little") + globals_stream.to_bytes(2, "little")
              + DBI_BUILD_NUMBER.to_bytes(2, "little") + publics_stream.to_bytes(2, "little") + bytes(2)
              + symbols_stream.to_bytes(2, "little") + bytes(2)
              + len(module_info).to_bytes(4, "little") + len(contribution_data).to_bytes(4, "little")
              + len(section_map).to_bytes(4, "little") + len(file_info).to_bytes(4, "little")
              + bytes(4) + bytes(4) + len(debug_data).to_bytes(4, "little") + bytes(4)
              + bytes(2) + machine.to_bytes(2, "little") + bytes(4))
    assert len(header) == DBI_HEADER_SIZE
    return header + module_info + contribution_data + section_map + file_info + debug_data
