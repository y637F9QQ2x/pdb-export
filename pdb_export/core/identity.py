"""Read the PE CodeView (``RSDS``) debug record: the GUID, age and PDB path a debugger matches a PDB against.

A Windows debugger accepts a PDB for a module only when the GUID and age in
the PDB's info stream equal the ones in the module's CodeView debug record.
The record is reached through the PE optional header's debug data directory
(index 6), which points at ``IMAGE_DEBUG_DIRECTORY`` entries; the entry of
type ``IMAGE_DEBUG_TYPE_CODEVIEW`` (2) points at the ``RSDS`` record:
signature (4 bytes), GUID (16 bytes, stored in its little-endian field
layout), age (4 bytes) and the NUL-terminated PDB path.

The parser reads the file through a ``read(offset, length) -> bytes``
callback, fetches only the headers and records it needs (each read is
capped), bounds-checks everything and raises only :class:`~.errors.ParseError`.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Callable

from .byte_reader import ByteReader
from .errors import ParseError, guard_parser

__all__ = [
    "CodeViewInfo",
    "MAX_PDB_PATH",
    "MAX_READ",
    "PeIdentity",
    "PeImage",
    "PeSection",
    "read_pe_identity",
    "read_pe_image",
]

Reader = Callable[[int, int], bytes]

#: Largest single read the parser issues.
MAX_READ = 1 << 20
MAX_PE_SECTIONS = 96
MAX_DEBUG_ENTRIES = 64
#: Longest PDB path accepted, in bytes: 32767 UTF-16 units (the Windows long-path limit) at up to 3 UTF-8 bytes each.
MAX_PDB_PATH = 32767 * 3

IMAGE_DEBUG_TYPE_CODEVIEW = 2
RSDS_HEADER_SIZE = 24


@dataclass(frozen=True, slots=True)
class CodeViewInfo:
    """The contents of a PE ``RSDS`` CodeView record."""

    guid: uuid.UUID
    age: int
    pdb_path: str

    @property
    def guid_bytes(self) -> bytes:
        """The GUID in the byte order the PE record and the PDB info stream store it (``uuid.bytes_le``)."""
        return self.guid.bytes_le

    @property
    def pdb_name(self) -> str:
        """The file name part of :attr:`pdb_path` (either path separator)."""
        return self.pdb_path.replace("\\", "/").rsplit("/", 1)[-1]

    @property
    def symbol_store_key(self) -> str:
        """The symbol-server directory key: the GUID as 32 upper-case hex digits, then the age in hex."""
        return f"{self.guid.hex.upper()}{self.age:X}"


@dataclass(frozen=True, slots=True)
class PeIdentity:
    """A PE image's machine type, optional-header kind and CodeView record (``None`` when it has none)."""

    machine: int
    pe32_plus: bool
    codeview: CodeViewInfo | None = None


@dataclass(frozen=True, slots=True)
class PeSection:
    """One section header of a PE image (``header`` is the raw 40-byte ``IMAGE_SECTION_HEADER``)."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    characteristics: int
    header: bytes

    @property
    def size(self) -> int:
        """The section's size in memory (``VirtualSize``, or the raw size when the virtual size is 0)."""
        return self.virtual_size or self.raw_size


@dataclass(frozen=True, slots=True)
class PeImage:
    """A PE image's identity, preferred image base, time stamp and section headers."""

    identity: PeIdentity
    image_base: int
    timestamp: int
    sections: tuple[PeSection, ...]


class _Source:
    """Bounded random access to the file through the callback."""

    __slots__ = ("_read", "size")

    def __init__(self, read: Reader, size: int | None) -> None:
        self._read = read
        self.size = size

    def get(self, offset: int, length: int, what: str) -> bytes:
        if offset < 0 or length < 0 or length > MAX_READ:
            raise ParseError(f"{what} is too large or out of range", offset)
        if self.size is not None and (offset > self.size or length > self.size - offset):
            raise ParseError(f"{what} extends past the end of the file", offset)
        try:
            data = self._read(offset, length)
        except ParseError:
            raise
        except Exception as exc:  # noqa: BLE001 - the callback is foreign code (a Binary Ninja view)
            raise ParseError(f"cannot read {what}: {type(exc).__name__}", offset) from None
        if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < length:
            raise ParseError(f"{what} is truncated", offset)
        return bytes(data[:length])


def read_pe_identity(read: Reader, size: int | None = None) -> PeIdentity | None:
    """Identify a PE image and its CodeView record; ``None`` when the file is not a PE image.

    ``read(offset, length)`` returns file bytes; ``size`` (when known) bounds
    every read.  Raises :class:`ParseError` for a PE file with malformed
    headers or a malformed ``RSDS`` record.  A PE image without a debug
    directory or without an ``RSDS`` entry gives a :class:`PeIdentity` whose
    ``codeview`` is ``None``.
    """
    if not callable(read):
        raise TypeError("read must be callable")
    if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
        raise TypeError("size must be a non-negative int or None")
    return _read_pe_identity(_Source(read, size))


@guard_parser
def _read_pe_identity(source: _Source) -> PeIdentity | None:
    if source.size is not None and source.size < 64:
        return None
    try:
        dos_header = source.get(0, 64, "DOS header")
    except ParseError as exc:
        if "truncated" in exc.reason:
            return None  # a file shorter than a DOS header
        raise
    if dos_header[:2] != b"MZ":
        return None
    dos = ByteReader(dos_header)
    dos.seek(0x3C)
    pe_offset = dos.u32()
    try:
        signature = source.get(pe_offset, 24, "PE header")
    except ParseError as exc:
        if "past the end" in exc.reason or "truncated" in exc.reason:
            return None  # an MZ file without a PE header (DOS or corrupt e_lfanew)
        raise
    if signature[:4] != b"PE\x00\x00":
        return None
    coff = ByteReader(signature)
    coff.seek(4)
    machine, section_count = coff.u16(), coff.u16()
    coff.skip(12)
    optional_size = coff.u16()
    if section_count > MAX_PE_SECTIONS or optional_size < 2:
        raise ParseError("unsupported PE section table or optional header", pe_offset)
    optional = ByteReader(source.get(pe_offset + 24, optional_size, "PE optional header"))
    magic = optional.u16()
    if magic not in (0x10B, 0x20B):
        raise ParseError(f"unknown PE optional header magic {magic:#x}", pe_offset + 24)
    pe32_plus = magic == 0x20B
    plain = PeIdentity(machine, pe32_plus)
    count_offset = 108 if pe32_plus else 92
    if optional_size < count_offset + 4 + 7 * 8:
        return plain
    optional.seek(count_offset)
    if optional.u32() <= 6:
        return plain  # NumberOfRvaAndSizes does not reach the debug directory
    optional.seek(count_offset + 4 + 6 * 8)
    debug_rva, debug_size = optional.u32(), optional.u32()
    if not debug_rva or not debug_size:
        return plain
    sections_offset = pe_offset + 24 + optional_size
    table = ByteReader(source.get(sections_offset, section_count * 40, "PE section table"))
    debug_offset = None
    for index in range(section_count):
        table.seek(index * 40 + 8)
        virtual_size, virtual_address, raw_size, raw_pointer = table.u32(), table.u32(), table.u32(), table.u32()
        if virtual_address <= debug_rva < virtual_address + max(virtual_size, raw_size):
            debug_offset = raw_pointer + (debug_rva - virtual_address)
            break
    if debug_offset is None:
        return plain
    entries = min(debug_size // 28, MAX_DEBUG_ENTRIES)
    directory = ByteReader(source.get(debug_offset, entries * 28, "PE debug directory"))
    for index in range(entries):
        directory.seek(index * 28 + 12)
        debug_type, data_size = directory.u32(), directory.u32()
        directory.skip(4)  # AddressOfRawData
        data_pointer = directory.u32()
        if debug_type != IMAGE_DEBUG_TYPE_CODEVIEW or data_size < RSDS_HEADER_SIZE:
            continue
        if source.get(data_pointer, 4, "CodeView signature") != b"RSDS":
            continue  # e.g. an old NB10 record, which carries no GUID
        return PeIdentity(machine, pe32_plus, _read_rsds(source, data_pointer, data_size))
    return plain


def _read_rsds(source: _Source, offset: int, size: int) -> CodeViewInfo:
    """Decode the ``RSDS`` record of ``size`` bytes at ``offset`` (the size includes the path's terminator)."""
    length = min(size, RSDS_HEADER_SIZE + MAX_PDB_PATH + 1)
    record = ByteReader(source.get(offset, length, "CodeView record"))
    record.skip(4)  # "RSDS"
    guid = uuid.UUID(bytes_le=record.read(16))
    age = record.u32()
    path = record.read(record.remaining)
    end = path.find(b"\x00")
    if end < 0:
        if size > length:
            raise ParseError(f"PDB path is longer than {MAX_PDB_PATH} bytes", offset + RSDS_HEADER_SIZE)
        end = len(path)  # a record whose size leaves out the terminator
    return CodeViewInfo(guid, age, path[:end].decode("utf-8", "replace"))


def read_pe_image(read: Reader, size: int | None = None) -> PeImage | None:
    """Like :func:`read_pe_identity`, plus the image base, time stamp and every section header.

    ``None`` when the file is not a PE image; :class:`ParseError` when its
    headers or section table are malformed.
    """
    identity = read_pe_identity(read, size)
    if identity is None:
        return None
    return _read_pe_layout(_Source(read, size), identity)


@guard_parser
def _read_pe_layout(source: _Source, identity: PeIdentity) -> PeImage:
    dos = ByteReader(source.get(0, 64, "DOS header"))
    dos.seek(0x3C)
    pe_offset = dos.u32()
    coff = ByteReader(source.get(pe_offset, 24, "PE header"))
    coff.seek(6)
    section_count, timestamp = coff.u16(), coff.u32()
    coff.skip(8)
    optional_size = coff.u16()
    optional = source.get(pe_offset + 24, optional_size, "PE optional header")
    base_offset, base_size = (24, 8) if identity.pe32_plus else (28, 4)
    image_base = 0
    if len(optional) >= base_offset + base_size:
        image_base = int.from_bytes(optional[base_offset:base_offset + base_size], "little")
    table = source.get(pe_offset + 24 + optional_size, section_count * 40, "PE section table")
    sections = []
    for index in range(section_count):
        header = table[index * 40:(index + 1) * 40]
        fields = ByteReader(header)
        name = fields.read(8).rstrip(b"\x00").decode("utf-8", "replace")
        virtual_size, virtual_address, raw_size = fields.u32(), fields.u32(), fields.u32()
        fields.skip(16)
        sections.append(PeSection(name, virtual_address, virtual_size, raw_size, fields.u32(), header))
    return PeImage(identity, image_base, timestamp, tuple(sections))
