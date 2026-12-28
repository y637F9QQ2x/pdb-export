"""The hash functions a PDB reader uses to find names and type records.

* :func:`hash_v1` is the reference implementation's ``Hasher::lhashPbCb``
  (LLVM ``hashStringV1``): the name hash of the global and public symbol hash
  tables, the ``/names`` string table, the named stream map (truncated to 16
  bits) and of user-defined type records in the TPI hash stream.
* :func:`hash_v2` is ``HasherV2::HashULONG`` (LLVM ``hashStringV2``), used by
  string tables whose header says hash version 2.
* :func:`hash_buffer_v8` is ``SigForPbCb`` (LLVM ``hashBufferV8``): a CRC-32
  without the final inversion, started from 0, used for every other type
  record.
"""

from __future__ import annotations

import zlib

__all__ = ["hash_buffer_v8", "hash_v1", "hash_v2"]

_MASK = 0xFFFFFFFF


def hash_v1(data: bytes) -> int:
    """``hashStringV1``: XOR of the little-endian 32-bit words, then of the 16-bit and 8-bit tail, then mixed."""
    result = 0
    whole = len(data) - len(data) % 4
    for position in range(0, whole, 4):
        result ^= int.from_bytes(data[position:position + 4], "little")
    tail = data[whole:]
    if len(tail) >= 2:
        result ^= int.from_bytes(tail[:2], "little")
        tail = tail[2:]
    if tail:
        result ^= tail[0]
    result |= 0x20202020
    result ^= result >> 11
    return (result ^ (result >> 16)) & _MASK


def hash_v2(data: bytes) -> int:
    """``hashStringV2``: a shift-add hash over the 32-bit words and then the remaining bytes."""
    value = 0xB170A1BF
    whole = len(data) - len(data) % 4
    items = [int.from_bytes(data[position:position + 4], "little") for position in range(0, whole, 4)]
    items += list(data[whole:])
    for item in items:
        value = (value + item) & _MASK
        value = (value + (value << 10)) & _MASK
        value ^= value >> 6
    return (value * 1664525 + 1013904223) & _MASK


def hash_buffer_v8(data: bytes) -> int:
    """CRC-32 (reflected polynomial 0xEDB88320) started from 0 and without the final inversion."""
    # zlib.crc32 inverts the running value before and after; starting it from ~0 cancels the first inversion.
    return zlib.crc32(data, _MASK) ^ _MASK
