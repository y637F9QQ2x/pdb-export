"""The MSF 7.0 container ("multi-stream file") that holds a PDB's streams.

The file is an array of fixed-size blocks.  Block 0 holds the super block
(magic, block size, the active free block map, the block count, the size of
the stream directory and the block that lists the directory's blocks).
Blocks 1 and 2, and the blocks at the same position in every later interval
of ``block size`` blocks, belong to the two free block maps: bitmaps with a
set bit for every unused block.  The stream directory lists every stream's
size and blocks; it is stored in blocks of its own.  The layout follows the
LLVM project's documentation of the format ("The MSF File Format").
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Sequence

from .byte_reader import ByteReader
from .codeview import PROGRESS_EVERY
from .errors import ExportError, ParseError, guard_parser

__all__ = [
    "BLOCK_SIZE",
    "MSF_MAGIC",
    "NIL_STREAM_SIZE",
    "MsfFile",
    "build_msf",
    "read_msf",
]

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
BLOCK_SIZE = 4096
#: Valid block sizes.
BLOCK_SIZES = frozenset({512, 1024, 2048, 4096})
#: Stream size that marks a deleted ("nil") stream, which has no blocks.
NIL_STREAM_SIZE = 0xFFFFFFFF
SUPER_BLOCK_SIZE = 56
#: Largest PDB the writer produces (the format's block numbers and sizes are 32-bit).
MAX_FILE_SIZE = 1 << 32


def _blocks_for(size: int, block_size: int) -> int:
    return -(-size // block_size)


def _is_fpm_block(index: int, block_size: int) -> bool:
    return index % block_size in (1, 2)


def build_msf(streams: Sequence[bytes], block_size: int = BLOCK_SIZE, *,
              progress: Callable[[str], None] | None = None) -> bytes:
    """Lay ``streams`` (stream 0 first) out in an MSF file and return its bytes.

    Blocks are assigned in stream order after the super block and the first
    free block maps, skipping the free block map positions of later
    intervals; the directory and the block that lists its blocks come last.
    Free block map 1 is active: it marks every block of the file as used,
    and the alternate map is left all free (both as LLVM writes them).
    ``progress`` (optional) is called every :data:`~.codeview.PROGRESS_EVERY`
    blocks copied and may raise to stop.
    """
    if block_size not in BLOCK_SIZES:
        raise ExportError(f"unsupported MSF block size {block_size}")
    next_block = 3

    def allocate(count: int) -> list[int]:
        nonlocal next_block
        blocks = []
        while len(blocks) < count:
            if not _is_fpm_block(next_block, block_size):
                blocks.append(next_block)
            next_block += 1
        return blocks

    stream_blocks = [allocate(_blocks_for(len(stream), block_size)) for stream in streams]
    directory = bytearray(len(streams).to_bytes(4, "little"))
    for stream in streams:
        directory += len(stream).to_bytes(4, "little")
    for blocks in stream_blocks:
        for block in blocks:
            directory += block.to_bytes(4, "little")
    directory_blocks = allocate(_blocks_for(len(directory), block_size))
    if len(directory_blocks) * 4 > block_size:
        raise ExportError("the PDB has too many blocks for one block map (its streams are too large)")
    (map_block,) = allocate(1)
    num_blocks = next_block
    if num_blocks * block_size > MAX_FILE_SIZE:
        raise ExportError("the PDB would be larger than 4 GiB")
    out = bytearray(num_blocks * block_size)
    header = (MSF_MAGIC + block_size.to_bytes(4, "little") + (1).to_bytes(4, "little")
              + num_blocks.to_bytes(4, "little") + len(directory).to_bytes(4, "little") + bytes(4)
              + map_block.to_bytes(4, "little"))
    out[:len(header)] = header
    # Free block maps: interval k holds map 1 at block k * block_size + 1 and map 2 one block later.
    bits_per_block = block_size * 8
    for interval in range(_blocks_for(num_blocks, block_size)):
        first = interval * block_size + 1
        if first < num_blocks:
            covered = interval * bits_per_block  # first block number this map block describes
            used = max(0, min(num_blocks - covered, bits_per_block))
            page = bytearray(b"\xff" * block_size)
            page[:used // 8] = bytes(used // 8)
            if used % 8:
                page[used // 8] = (0xFF << (used % 8)) & 0xFF
            out[first * block_size:(first + 1) * block_size] = page
        if first + 1 < num_blocks:
            out[(first + 1) * block_size:(first + 2) * block_size] = b"\xff" * block_size
    copied = 0
    for stream, blocks in zip(streams, stream_blocks):
        for position, block in enumerate(blocks):
            if progress is not None and copied % PROGRESS_EVERY == 0:
                progress("laying out the file")
            copied += 1
            chunk = stream[position * block_size:(position + 1) * block_size]
            out[block * block_size:block * block_size + len(chunk)] = chunk
    for position, block in enumerate(directory_blocks):
        chunk = directory[position * block_size:(position + 1) * block_size]
        out[block * block_size:block * block_size + len(chunk)] = chunk
    block_list = b"".join(block.to_bytes(4, "little") for block in directory_blocks)
    out[map_block * block_size:map_block * block_size + len(block_list)] = block_list
    return bytes(out)


@dataclass(frozen=True)
class MsfFile:
    """A parsed MSF file: its geometry and every stream's bytes (``None`` for a deleted stream)."""

    block_size: int
    num_blocks: int
    free_block_map: int
    streams: tuple[bytes | None, ...]
    stream_blocks: tuple[tuple[int, ...], ...]
    directory_blocks: tuple[int, ...]
    block_map_block: int

    def stream(self, index: int) -> bytes:
        """Stream ``index``; :class:`ParseError` when it does not exist or was deleted."""
        if not 0 <= index < len(self.streams):
            raise ParseError(f"stream {index} does not exist")
        data = self.streams[index]
        if data is None:
            raise ParseError(f"stream {index} was deleted")
        return data


def read_msf(data: bytes) -> MsfFile:
    """Parse an MSF 7.0 file; raises :class:`ParseError` for anything malformed."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes-like, not {type(data).__name__}")
    return _read_msf(bytes(data))


@guard_parser
def _read_msf(data: bytes) -> MsfFile:
    reader = ByteReader(data)
    if len(data) < SUPER_BLOCK_SIZE or reader.read(len(MSF_MAGIC)) != MSF_MAGIC:
        raise ParseError("not an MSF 7.0 file (bad magic)", 0)
    block_size, free_block_map, num_blocks, directory_size = reader.u32(), reader.u32(), reader.u32(), reader.u32()
    reader.skip(4)
    map_block = reader.u32()
    if block_size not in BLOCK_SIZES:
        raise ParseError(f"unsupported block size {block_size}", 32)
    if free_block_map not in (1, 2):
        raise ParseError(f"invalid free block map block {free_block_map}", 36)
    if num_blocks < 3 or num_blocks * block_size > len(data):
        raise ParseError(f"the file is shorter than its {num_blocks} blocks", 40)
    if directory_size < 4:
        raise ParseError("the stream directory is empty", 44)
    directory_block_count = _blocks_for(directory_size, block_size)
    if directory_block_count * 4 > block_size:
        raise ParseError("the stream directory needs more than one block map block", 44)

    def block_reader(block: int, what: str) -> ByteReader:
        if not 0 < block < num_blocks:
            raise ParseError(f"{what} refers to block {block}, outside the file")
        return ByteReader(data, block * block_size, block_size)

    map_reader = block_reader(map_block, "the block map")
    directory_blocks = tuple(map_reader.u32() for _ in range(directory_block_count))
    directory_data = b"".join(block_reader(block, "the stream directory").read(block_size)
                              for block in directory_blocks)[:directory_size]
    directory = ByteReader(directory_data)
    count = directory.u32()
    if count > directory.remaining // 4:
        raise ParseError(f"the stream directory lists {count} streams but has room for fewer")
    sizes = [directory.u32() for _ in range(count)]
    block_counts = [0 if size == NIL_STREAM_SIZE else _blocks_for(size, block_size) for size in sizes]
    total = sum(block_counts)
    if total > num_blocks or total * 4 > directory.remaining:
        raise ParseError("the stream directory lists more stream blocks than the file has")
    streams: list[bytes | None] = []
    stream_blocks = []
    for size, blocks_needed in zip(sizes, block_counts):
        blocks = tuple(directory.u32() for _ in range(blocks_needed))
        stream_blocks.append(blocks)
        if size == NIL_STREAM_SIZE:
            streams.append(None)
            continue
        parts = [block_reader(block, "a stream").read(block_size) for block in blocks]
        streams.append(b"".join(parts)[:size])
    return MsfFile(block_size, num_blocks, free_block_map, tuple(streams), tuple(stream_blocks), directory_blocks,
                   map_block)
