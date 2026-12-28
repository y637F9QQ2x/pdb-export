"""PDB hash functions, checked against straightforward reference implementations written from their definitions.

The plugin's implementations were also checked against Microsoft-built PDBs
(every global and public symbol in its hash bucket, every type record's hash
value); the frozen values below guard against regressions.
"""

from __future__ import annotations

import random
import struct

from pdb_export.core.hashing import hash_buffer_v8, hash_v1, hash_v2


def reference_v1(data: bytes) -> int:
    result = 0
    words = len(data) // 4
    for (value,) in struct.iter_unpack("<I", data[:words * 4]):
        result ^= value
    rest = data[words * 4:]
    if len(rest) >= 2:
        result ^= struct.unpack("<H", rest[:2])[0]
        rest = rest[2:]
    if rest:
        result ^= rest[0]
    result |= 0x20202020
    result ^= result >> 11
    return (result ^ (result >> 16)) & 0xFFFFFFFF


def reference_v2(data: bytes) -> int:
    value = 0xB170A1BF
    words = len(data) // 4
    items = [item for (item,) in struct.iter_unpack("<I", data[:words * 4])] + list(data[words * 4:])
    for item in items:
        value = (value + item) & 0xFFFFFFFF
        value = (value + (value << 10)) & 0xFFFFFFFF
        value ^= value >> 6
    return (value * 1664525 + 1013904223) & 0xFFFFFFFF


def reference_crc(data: bytes) -> int:
    table = []
    for index in range(256):
        value = index
        for _ in range(8):
            value = (value >> 1) ^ 0xEDB88320 if value & 1 else value >> 1
        table.append(value)
    crc = 0
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def test_against_references():
    rng = random.Random(42)
    samples = [b"", b"a", b"ab", b"abc", b"abcd", b"abcde", b"/names", b"main", b"\xff\xfe\xfd"]
    samples += [bytes(rng.randrange(256) for _ in range(rng.randrange(40))) for _ in range(300)]
    for data in samples:
        assert hash_v1(data) == reference_v1(data), data
        assert hash_v2(data) == reference_v2(data), data
        assert hash_buffer_v8(data) == reference_crc(data), data


def test_frozen_values():
    assert hash_v1(b"/names") == reference_v1(b"/names")
    assert hash_v1(b"") == 0x20202020 ^ (0x20202020 >> 11) ^ ((0x20202020 ^ (0x20202020 >> 11)) >> 16)
    assert hash_buffer_v8(b"") == 0
    # The CRC-32 table walk started from 0 and without the final inversion (not the usual 0xCBF43926).
    assert hash_buffer_v8(b"123456789") == reference_crc(b"123456789") == 0x2DFD2D88
    assert hash_v1(b"MAIN") == hash_v1(b"main")  # the hash ignores ASCII case in the final mix
