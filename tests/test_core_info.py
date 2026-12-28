"""The PDB info stream (identity, named stream map, feature codes) and the /names string table."""

from __future__ import annotations

import uuid

import pytest

from pdb_export.core import reader
from pdb_export.core.errors import ExportError, ParseError
from pdb_export.core.hashing import hash_v1
from pdb_export.core.info import (
    FEATURE_VC140,
    INFO_HEADER_SIZE,
    PDB_VERSION_VC70,
    STRING_TABLE_SIGNATURE,
    _named_stream_capacity,
    build_info_stream,
    build_string_table,
    named_stream_bucket,
    string_table_buckets,
)

GUID = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")


def test_info_stream_layout():
    data = build_info_stream(GUID, 7, 0x1234, [("/names", 5)])
    assert data[:4] == PDB_VERSION_VC70.to_bytes(4, "little")
    assert data[4:8] == (0x1234).to_bytes(4, "little") and data[8:12] == (7).to_bytes(4, "little")
    assert data[12:28] == GUID.bytes_le
    assert data[INFO_HEADER_SIZE:INFO_HEADER_SIZE + 4] == (7).to_bytes(4, "little")  # "/names\0"
    assert data.endswith((0).to_bytes(4, "little") + FEATURE_VC140.to_bytes(4, "little"))  # niMac, VC140
    info = reader._read_info(data)
    assert (info.version, info.signature, info.age, info.guid) == (PDB_VERSION_VC70, 0x1234, 7, GUID)
    assert info.named_streams == {"/names": 5} and info.features == (FEATURE_VC140,)


def test_named_stream_map_grows_and_probes():
    assert [_named_stream_capacity(count) for count in range(7)] == [1, 2, 4, 6, 6, 10, 10]
    names = [(f"/stream{index}", 10 + index) for index in range(40)]
    info = reader._read_info(build_info_stream(GUID, 1, 0, names))
    assert info.named_streams == dict(names)
    assert named_stream_bucket(b"/names", 2) == (hash_v1(b"/names") & 0xFFFF) % 2
    empty = reader._read_info(build_info_stream(GUID, 1, 0, []))
    assert empty.named_streams == {}


def _info(names: bytes, size: int, capacity: int, present: list[int], deleted: list[int],
          pairs: list[tuple[int, int]]) -> bytes:
    def vector(words: list[int]) -> bytes:
        return len(words).to_bytes(4, "little") + b"".join(word.to_bytes(4, "little") for word in words)

    header = PDB_VERSION_VC70.to_bytes(4, "little") + bytes(8) + GUID.bytes_le
    body = len(names).to_bytes(4, "little") + names + size.to_bytes(4, "little") + capacity.to_bytes(4, "little")
    body += vector(present) + vector(deleted)
    body += b"".join(key.to_bytes(4, "little") + value.to_bytes(4, "little") for key, value in pairs)
    return header + body + bytes(4)


def test_named_stream_map_errors():
    bucket = named_stream_bucket(b"/names", 4)
    assert reader._read_info(_info(b"/names\x00", 1, 4, [1 << bucket], [], [(0, 5)])).named_streams == {"/names": 5}
    cases = [
        (b"\x00" * 10, "truncated"),
        (_info(b"/names\x00", 1, 0, [], [], []), "invalid named stream map"),
        (_info(b"/names\x00", 2, 1, [1], [], []), "invalid named stream map"),
        (_info(b"/names\x00", 1, 4, [0b11], [], [(0, 5), (0, 6)]), "present bits"),
        (_info(b"/names\x00", 1, 4, [1 << 5], [], [(0, 5)]), "present bits"),
        (_info(b"/names\x00", 1, 4, [1 << bucket], [1 << bucket], [(0, 5)]), "both present and deleted"),
        (_info(b"/names\x00", 1, 4, [1 << ((bucket + 2) % 4)], [], [(0, 5)]), "cannot be found"),
        (_info(b"/names\x00", 1, 4, [1 << bucket], [], [(30, 5)]), "outside its buffer"),
        (_info(b"/names", 1, 4, [1 << bucket], [], [(0, 5)]), "not NUL-terminated"),
        (PDB_VERSION_VC70.to_bytes(4, "little") + bytes(24) + bytes(4) + (1).to_bytes(4, "little")
         + (4).to_bytes(4, "little") + (1000).to_bytes(4, "little"), "longer than its stream"),
    ]
    for data, message in cases:
        with pytest.raises(ParseError, match=message):
            reader._read_info(data)


def test_string_table():
    assert [string_table_buckets(count) for count in (0, 1, 2, 3, 4, 6, 9)] == [1, 2, 4, 4, 7, 11, 17]
    data, offsets = build_string_table(["a.c", "b.h", "a.c", "", "dir/c.cpp"])
    assert offsets == {"a.c": 1, "b.h": 5, "dir/c.cpp": 9}
    assert data[:4] == STRING_TABLE_SIGNATURE.to_bytes(4, "little")
    assert reader._read_string_table(data) == {1: "a.c", 5: "b.h", 9: "dir/c.cpp"}
    empty, _ = build_string_table(())
    assert reader._read_string_table(empty) == {}
    many, offsets = build_string_table([f"file{index}.c" for index in range(300)])
    assert len(reader._read_string_table(many)) == 300
    with pytest.raises(ExportError, match="NUL"):
        build_string_table(["a\x00b"])


def _table(version: int, buffer: bytes, buckets: list[int], count: int) -> bytes:
    return (STRING_TABLE_SIGNATURE.to_bytes(4, "little") + version.to_bytes(4, "little")
            + len(buffer).to_bytes(4, "little") + buffer + len(buckets).to_bytes(4, "little")
            + b"".join(value.to_bytes(4, "little") for value in buckets) + count.to_bytes(4, "little"))


def test_string_table_versions_and_errors():
    from pdb_export.core.hashing import hash_v2

    buffer = b"\x00abc\x00"
    slot = hash_v2(b"abc") % 3
    buckets = [0, 0, 0]
    buckets[slot] = 1
    assert reader._read_string_table(_table(2, buffer, buckets, 1)) == {1: "abc"}
    full = [1, 1]  # every bucket occupied: every entry can be reached
    assert reader._read_string_table(_table(1, b"\x00a\x00", full, 1)) == {1: "a"}
    wrong = [0, 0, 0]
    wrong[(hash_v1(b"abc") + 1) % 3] = 1
    cases = [
        (b"\x00" * 16, "bad signature"),
        (_table(3, buffer, [0], 0), "unknown /names hash version"),
        (_table(1, buffer, wrong, 1), "cannot be found"),
        (_table(1, buffer, [9], 1), "outside its buffer"),
        (_table(1, b"\x00" + b"x" * 5000, [1], 1), "not NUL-terminated"),
        (_table(1, buffer, [0, 0, 0], 1), "claims 1 strings"),
        (STRING_TABLE_SIGNATURE.to_bytes(4, "little") + (1).to_bytes(4, "little") + (0).to_bytes(4, "little")
         + (1000).to_bytes(4, "little"), "bucket array is longer"),
    ]
    for data, message in cases:
        with pytest.raises(ParseError, match=message):
            reader._read_string_table(data)


def test_occupied_runs():
    assert reader._occupied_runs([]) == []
    assert reader._occupied_runs([1, 1]) == [2, 2]
    assert reader._occupied_runs([0, 1, 1, 0, 1]) == [1, 0, 1, 2, 0]
