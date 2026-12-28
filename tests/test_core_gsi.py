"""The global (GSI) and public (PSI) symbol hash streams: layout, bucket order and the address map."""

from __future__ import annotations

import functools

from pdb_export.core import codeview as cv
from pdb_export.core.byte_reader import ByteReader
from pdb_export.core.gsi import (
    BITMAP_WORDS,
    GSI_HASH_SIGNATURE,
    GSI_HASH_VERSION,
    IPHR_HASH,
    PSI_HEADER_SIZE,
    bucket_of,
    build_hash_table,
    build_publics_stream,
    gsi_compare,
)
from pdb_export.core.hashing import hash_v1
from pdb_export.core.reader import _read_hash_table, _read_publics, _read_symbols
from pdb_export.core.symbols import public_record, udt_record


def test_gsi_order():
    assert gsi_compare(b"ab", b"abc") == -1 and gsi_compare(b"abc", b"ab") == 1
    assert gsi_compare(b"ABC", b"abc") == 0 and gsi_compare(b"abd", b"ABC") == 1
    assert gsi_compare(b"\xc3\xa9", b"\xc3\xa8") == 1  # non-ASCII: byte order
    assert gsi_compare(b"Z\xc3", b"a\xc3") == -1  # mixed: byte order ("Z" < "a")
    assert bucket_of(b"main") == hash_v1(b"main") % IPHR_HASH


def _records(names: list[bytes]) -> tuple[bytes, dict]:
    stream = bytearray()
    entries = []
    for name in names:
        record, _ = udt_record(name.decode(), cv.T_INT4)
        entries.append((record.name, len(stream)))
        stream += record.data
    return bytes(stream), entries


def test_hash_table_layout():
    names = [b"alpha", b"Alpha", b"beta", b"gamma", b"x", b"y" * 300]
    stream, entries = _records(names)
    table = build_hash_table(entries)
    reader = ByteReader(table)
    assert (reader.u32(), reader.u32()) == (GSI_HASH_SIGNATURE, GSI_HASH_VERSION)
    records_size, bucket_size = reader.u32(), reader.u32()
    assert records_size == 8 * len(names)
    pairs = [(reader.u32(), reader.u32()) for _ in names]
    assert all(references == 1 for _, references in pairs)
    bitmap = [reader.u32() for _ in range(BITMAP_WORDS)]
    buckets = [index for index in range(IPHR_HASH) if bitmap[index // 32] >> (index % 32) & 1]
    assert bucket_size == 4 * (BITMAP_WORDS + len(buckets))
    starts = [reader.u32() for _ in buckets]
    assert starts[0] == 0 and all(start % 12 == 0 for start in starts) and reader.at_end
    symbols = {entry.offset: entry for entry in _read_symbols(stream, 0, "records")}
    assert sorted(_read_hash_table(ByteReader(table), symbols, "test")) == sorted(offset for _, offset in entries)
    assert {offset - 1 for offset, _ in pairs} == {offset for _, offset in entries}
    empty = build_hash_table([])
    assert len(empty) == 16 + 4 * BITMAP_WORDS and _read_hash_table(ByteReader(empty), {}, "empty") == []


def test_hash_table_orders_each_bucket():
    names = [f"name{index}".encode() for index in range(3000)]
    stream, entries = _records(names)
    table = build_hash_table(entries)
    symbols = {entry.offset: entry for entry in _read_symbols(stream, 0, "records")}
    offsets = _read_hash_table(ByteReader(table), symbols, "test")  # checks bucket membership and order
    chains: dict[int, list[bytes]] = {}
    for offset in offsets:
        name = symbols[offset].fields["raw_name"]
        chains.setdefault(bucket_of(name), []).append(name)
    for chain in chains.values():
        assert chain == sorted(chain, key=functools.cmp_to_key(gsi_compare))


def test_publics_stream():
    records = [public_record(name, segment, offset, function=True)[0]
               for name, segment, offset in (("c", 2, 0), ("a", 1, 8), ("b", 1, 4), ("d", 1, 4))]
    stream = bytearray()
    entries = []
    for record in records:
        entries.append((record, len(stream)))
        stream += record.data
    data = build_publics_stream(entries)
    reader = ByteReader(data)
    hash_size, map_size = reader.u32(), reader.u32()
    assert map_size == 16 and reader.read(PSI_HEADER_SIZE - 8) == bytes(PSI_HEADER_SIZE - 8)
    symbols = {entry.offset: entry for entry in _read_symbols(bytes(stream), 0, "records")}
    offsets, address_map = _read_publics(data, symbols)
    names = [symbols[offset].fields["name"] for offset in address_map]
    assert names == ["b", "d", "a", "c"] and len(data) == PSI_HEADER_SIZE + hash_size + map_size
    assert sorted(offsets) == sorted(address_map)
