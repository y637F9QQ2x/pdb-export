"""The PDB info stream (stream 1) and the ``/names`` string table.

The info stream carries the identity a debugger matches against the image's
CodeView record (version, time stamp, age and GUID), the *named stream map*
(stream names such as ``/names`` to stream numbers) and the feature codes.
The map is a serialized hash table keyed by the 16-bit
:func:`~.hashing.hash_v1` of each name, followed by the reference
implementation's ``niMac`` word (0).  ``/names`` is a string table:
header, string buffer (offset 0 is the empty string), a hash table of string
offsets and the string count.
"""

from __future__ import annotations

import uuid
from typing import Sequence

from .errors import ExportError
from .hashing import hash_v1

__all__ = [
    "FEATURE_VC140",
    "INFO_HEADER_SIZE",
    "PDB_VERSION_VC70",
    "STRING_TABLE_SIGNATURE",
    "build_info_stream",
    "build_string_table",
    "named_stream_bucket",
    "string_table_buckets",
]

PDB_VERSION_VC70 = 20000404
FEATURE_VC140 = 20140508
INFO_HEADER_SIZE = 28
STRING_TABLE_SIGNATURE = 0xEFFEEFFE


def named_stream_bucket(name: bytes, capacity: int) -> int:
    """First bucket probed for a stream name: ``hash_v1`` truncated to 16 bits, modulo the capacity."""
    return (hash_v1(name) & 0xFFFF) % capacity


def _named_stream_capacity(count: int) -> int:
    """The capacity LLVM's map reaches after ``count`` insertions (start 1; grow to twice the load limit)."""
    capacity = 1
    for size in range(1, count + 1):
        limit = capacity * 2 // 3 + 1
        if size >= limit:
            capacity = limit * 2
    return capacity


def _bit_vector(bits: Sequence[int]) -> bytes:
    """Serialized bit vector: word count, then the words (bit k in word k // 32)."""
    if not bits:
        return (0).to_bytes(4, "little")
    words = [0] * (max(bits) // 32 + 1)
    for bit in bits:
        words[bit // 32] |= 1 << (bit % 32)
    return len(words).to_bytes(4, "little") + b"".join(word.to_bytes(4, "little") for word in words)


def build_info_stream(guid: uuid.UUID, age: int, signature: int, named_streams: Sequence[tuple[str, int]]) -> bytes:
    """Stream 1: header, named stream map, ``niMac`` and the VC140 feature code."""
    header = (PDB_VERSION_VC70.to_bytes(4, "little") + signature.to_bytes(4, "little") + age.to_bytes(4, "little")
              + guid.bytes_le)
    names = bytearray()
    entries = []
    for name, stream in named_streams:
        entries.append((len(names), stream, name.encode("utf-8")))
        names += name.encode("utf-8") + b"\x00"
    capacity = _named_stream_capacity(len(entries))
    buckets: list[tuple[int, int] | None] = [None] * capacity
    for offset, stream, raw in entries:
        slot = named_stream_bucket(raw, capacity)
        while buckets[slot] is not None:
            slot = (slot + 1) % capacity
        buckets[slot] = (offset, stream)
    present = [index for index, entry in enumerate(buckets) if entry is not None]
    table = len(entries).to_bytes(4, "little") + capacity.to_bytes(4, "little")
    table += _bit_vector(present) + _bit_vector(())
    for index in present:
        offset, stream = buckets[index]  # type: ignore[misc]
        table += offset.to_bytes(4, "little") + stream.to_bytes(4, "little")
    named = len(names).to_bytes(4, "little") + bytes(names) + table + (0).to_bytes(4, "little")  # niMac
    return header + named + FEATURE_VC140.to_bytes(4, "little")


def string_table_buckets(count: int) -> int:
    """Bucket count of a ``/names`` table with ``count`` strings (the reference ``NMT::grow`` rule)."""
    buckets = 1
    for strings in range(1, count + 1):
        if buckets * 3 // 4 < strings:
            buckets = buckets * 3 // 2 + 1
    return buckets


def build_string_table(strings: Sequence[str]) -> tuple[bytes, dict[str, int]]:
    """The ``/names`` stream for ``strings`` and the offset of each string in it.

    Hash version 1: each string's offset is stored in bucket
    ``hash_v1(string) % buckets`` or the next free one.
    """
    buffer = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for text in strings:
        if text in offsets or not text:
            continue
        raw = text.encode("utf-8")
        if b"\x00" in raw:
            raise ExportError("a string table entry contains a NUL character")
        offsets[text] = len(buffer)
        buffer += raw + b"\x00"
    count = len(offsets)
    bucket_count = string_table_buckets(count)
    buckets = [0] * bucket_count
    for text, offset in offsets.items():
        slot = hash_v1(text.encode("utf-8")) % bucket_count
        while buckets[slot]:
            slot = (slot + 1) % bucket_count
        buckets[slot] = offset
    data = (STRING_TABLE_SIGNATURE.to_bytes(4, "little") + (1).to_bytes(4, "little")
            + len(buffer).to_bytes(4, "little") + bytes(buffer) + bucket_count.to_bytes(4, "little")
            + b"".join(value.to_bytes(4, "little") for value in buckets) + count.to_bytes(4, "little"))
    return data, offsets
