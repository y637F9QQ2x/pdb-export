"""The global (GSI) and public (PSI) symbol hash streams.

Both are a hash table over records in the symbol record stream: 4096
buckets chosen by :func:`~.hashing.hash_v1` of the record's name, stored
compressed as a bitmap of the non-empty buckets and, for each of them, where
its chain starts.  Within a bucket the records are sorted the way the
reference implementation searches them (shorter names first, then a
case-insensitive comparison), so that a lookup can stop early.  The public
stream adds a header and an address map: the offsets of all public records
sorted by section and offset.  The layout follows the LLVM project's PDB
writer (``GSIStreamBuilder``), which is the documented form of Microsoft's
``gsi.cpp``.
"""

from __future__ import annotations

import functools
from typing import Callable, Sequence

from .codeview import PROGRESS_EVERY
from .hashing import hash_v1
from .symbols import SymbolRecord

__all__ = [
    "GSI_HASH_SIGNATURE",
    "GSI_HASH_VERSION",
    "IPHR_HASH",
    "PSI_HEADER_SIZE",
    "bucket_of",
    "build_hash_table",
    "build_publics_stream",
    "gsi_compare",
]

IPHR_HASH = 4096
GSI_HASH_SIGNATURE = 0xFFFFFFFF
GSI_HASH_VERSION = 0xEFFE0000 + 19990810
#: Words in the bucket bitmap: one bit per bucket plus the (always empty) free-list bucket.
BITMAP_WORDS = (IPHR_HASH + 32) // 32
#: Size of a chain entry in the reference implementation's in-memory table, which bucket offsets count in.
HR_OFFSET_CALC_SIZE = 12
PSI_HEADER_SIZE = 28
#: Buckets sorted between two calls of the ``progress`` callback.
_BUCKETS_PER_PROGRESS = 512


def bucket_of(name: bytes) -> int:
    """The hash bucket of a symbol name."""
    return hash_v1(name) % IPHR_HASH


def gsi_compare(left: bytes, right: bytes) -> int:
    """``caseInsensitiveComparePchPchCchCch``: shorter names first; equal lengths compare case-insensitively
    when both are ASCII and byte by byte otherwise."""
    if len(left) != len(right):
        return -1 if len(left) < len(right) else 1
    if left.isascii() and right.isascii():
        left, right = left.lower(), right.lower()
    return (left > right) - (left < right)


def _entry_compare(left: tuple[bytes, int], right: tuple[bytes, int]) -> int:
    return gsi_compare(left[0], right[0]) or (left[1] > right[1]) - (left[1] < right[1])


def build_hash_table(records: Sequence[tuple[bytes, int]], *,
                     progress: Callable[[str], None] | None = None) -> bytes:
    """A GSI hash table over ``(name, offset in the symbol record stream)`` pairs.

    The table is the header (signature, version, size of the hash records,
    size of the bucket data), the hash records (offset + 1 and a reference
    count of 1) in bucket order, the bucket bitmap and the chain start of
    every non-empty bucket.  ``progress`` (optional) is called every
    :data:`~.codeview.PROGRESS_EVERY` records and may raise to stop.
    """
    buckets: list[list[tuple[bytes, int]]] = [[] for _ in range(IPHR_HASH)]
    for index, (name, offset) in enumerate(records):
        if progress is not None and index % PROGRESS_EVERY == 0:
            progress("hashing the symbol names")
        buckets[bucket_of(name)].append((name, offset))
    hash_records = bytearray()
    bitmap = [0] * BITMAP_WORDS
    starts = bytearray()
    count = 0
    for index, bucket in enumerate(buckets):
        if progress is not None and index % _BUCKETS_PER_PROGRESS == 0:
            progress("sorting the symbol hash table")
        if not bucket:
            continue
        bitmap[index // 32] |= 1 << (index % 32)
        starts += (count * HR_OFFSET_CALC_SIZE).to_bytes(4, "little")
        # The reference order (gsi_compare); records with equal names keep their stream order.
        for _, offset in sorted(bucket, key=functools.cmp_to_key(_entry_compare)):
            hash_records += (offset + 1).to_bytes(4, "little") + (1).to_bytes(4, "little")
            count += 1
    bucket_data = b"".join(word.to_bytes(4, "little") for word in bitmap) + bytes(starts)
    header = (GSI_HASH_SIGNATURE.to_bytes(4, "little") + GSI_HASH_VERSION.to_bytes(4, "little")
              + len(hash_records).to_bytes(4, "little") + len(bucket_data).to_bytes(4, "little"))
    return header + bytes(hash_records) + bucket_data


def build_publics_stream(publics: Sequence[tuple[SymbolRecord, int]], *,
                         progress: Callable[[str], None] | None = None) -> bytes:
    """The public symbol stream for ``(S_PUB32 record, offset in the symbol record stream)`` pairs.

    Layout: header (size of the hash table, size of the address map, no
    thunks, no section table), the hash table, then the address map.
    """
    table = build_hash_table([(record.name, offset) for record, offset in publics], progress=progress)
    if progress is not None:
        progress("building the public address map")
    ordered = sorted(publics, key=lambda item: (item[0].segment, item[0].offset, item[0].name))
    address_map = b"".join(offset.to_bytes(4, "little") for _, offset in ordered)
    header = (len(table).to_bytes(4, "little") + len(address_map).to_bytes(4, "little") + bytes(4) + bytes(4)
              + bytes(2) + bytes(2) + bytes(4) + bytes(4))
    return header + table + address_map
