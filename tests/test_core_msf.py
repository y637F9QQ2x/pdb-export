"""The MSF container: layout, free block maps across intervals, and the reader's checks."""

from __future__ import annotations

import pytest

from pdb_export.core import msf
from pdb_export.core.errors import ExportError, ParseError
from pdb_export.core.msf import MSF_MAGIC, NIL_STREAM_SIZE, build_msf, read_msf


def test_round_trip():
    streams = [b"", b"info" * 10, bytes(range(256)) * 40, b"x"]
    data = build_msf(streams)
    parsed = read_msf(data)
    assert parsed.streams == tuple(streams)
    assert parsed.block_size == 4096 and parsed.free_block_map == 1
    assert parsed.num_blocks * 4096 == len(data)
    assert parsed.stream_blocks[0] == () and len(parsed.stream_blocks[2]) == 3
    assert data.startswith(MSF_MAGIC)
    assert parsed.stream(1) == b"info" * 10
    with pytest.raises(ParseError, match="does not exist"):
        parsed.stream(4)
    assert read_msf(bytearray(data)).streams == parsed.streams


def test_free_block_maps():
    data = build_msf([b"a" * 5000])
    parsed = read_msf(data)
    fpm1 = data[4096:8192]
    used = parsed.num_blocks
    assert all(byte == 0 for byte in fpm1[:used // 8])
    assert fpm1[used // 8] == (0xFF << (used % 8)) & 0xFF
    assert set(fpm1[used // 8 + 1:]) == {0xFF}
    assert set(data[8192:12288]) == {0xFF}  # the alternate map: all free


def test_free_block_map_intervals_are_skipped():
    """With 512-byte blocks the map blocks repeat every 512 blocks; no stream may use them."""
    streams = [bytes([index % 251]) * 300_000 for index in range(3)]
    data = build_msf(streams, 512)
    parsed = read_msf(data)
    assert parsed.streams == tuple(streams)
    assert parsed.num_blocks > 1536
    used = [block for blocks in parsed.stream_blocks for block in blocks]
    used += list(parsed.directory_blocks) + [parsed.block_map_block]
    assert len(used) == len(set(used))
    assert not [block for block in used if block % 512 in (1, 2)]
    for interval in range(1, parsed.num_blocks // 512 + 1):
        first = interval * 512 + 1
        if first < parsed.num_blocks:
            covered = interval * 512 * 8  # this map block describes blocks from here on
            page = data[first * 512:(first + 1) * 512]
            assert set(page) == ({0xFF} if covered >= parsed.num_blocks else set(page))


def test_writer_limits(monkeypatch):
    with pytest.raises(ExportError, match="block size"):
        build_msf([b""], 1000)
    with pytest.raises(ExportError, match="one block map"):
        build_msf([bytes(512 * 16400)], 512)  # a 64 KiB block list needs more than one 512-byte block map block
    monkeypatch.setattr(msf, "MAX_FILE_SIZE", 8192)
    with pytest.raises(ExportError, match="larger than 4 GiB"):
        build_msf([bytes(10000)])


def _header(data: bytes, **fields) -> bytes:
    layout = {"block_size": 32, "fpm": 36, "blocks": 40, "directory": 44, "map": 52}
    out = bytearray(data)
    for name, value in fields.items():
        out[layout[name]:layout[name] + 4] = value.to_bytes(4, "little")
    return bytes(out)


def test_reader_rejects_bad_headers():
    good = build_msf([b"", b"abc"])
    cases = [
        (b"", "bad magic"), (b"Microsoft C/C++ MSF 2.00" + bytes(40), "bad magic"),
        (_header(good, block_size=1000), "unsupported block size"),
        (_header(good, fpm=3), "free block map"),
        (_header(good, blocks=1000), "shorter than"), (_header(good, blocks=2), "shorter than"),
        (_header(good, directory=0), "directory is empty"),
        (_header(good, directory=4096 * 1025), "more than one block map"),
        (_header(good, map=0), "outside the file"), (_header(good, map=999), "outside the file"),
    ]
    for data, message in cases:
        with pytest.raises(ParseError, match=message):
            read_msf(data)
    with pytest.raises(TypeError):
        read_msf("text")  # type: ignore[arg-type]


def _with_directory(directory: bytes) -> bytes:
    """A file whose directory (in block 3, listed by block 4) is ``directory``; stream data in blocks 5 to 7."""
    data = bytearray(8 * 4096)
    data[:32] = MSF_MAGIC
    for offset, value in ((32, 4096), (36, 1), (40, 8), (44, len(directory)), (52, 4)):
        data[offset:offset + 4] = value.to_bytes(4, "little")
    data[3 * 4096:3 * 4096 + len(directory)] = directory
    data[4 * 4096:4 * 4096 + 4] = (3).to_bytes(4, "little")
    data[5 * 4096:5 * 4096 + 5] = b"hello"
    return bytes(data)


def _words(*values: int) -> bytes:
    return b"".join(value.to_bytes(4, "little") for value in values)


def test_reader_directory_checks():
    parsed = read_msf(_with_directory(_words(2, 5, NIL_STREAM_SIZE, 5)))
    assert parsed.streams == (b"hello", None)
    with pytest.raises(ParseError, match="was deleted"):
        parsed.stream(1)
    for directory, message in (
            (_words(100), "lists 100 streams"),
            (_words(1, 4096 * 100), "more stream blocks"),
            (_words(1, 5), "more stream blocks"),
            (_words(1, 5, 9), "outside the file"),
            (_words(1, 5, 0), "outside the file")):
        with pytest.raises(ParseError, match=message):
            read_msf(_with_directory(directory))
