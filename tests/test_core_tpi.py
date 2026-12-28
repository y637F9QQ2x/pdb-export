"""The type table: records, deduplication, field-list continuation, hashes and the lowering of every type kind."""

from __future__ import annotations

import ast
import inspect
import uuid
from collections import Counter

import pytest

from pdb_export.core import codeview as cv
from pdb_export.core import tpi
from pdb_export.core.byte_reader import ByteReader
from pdb_export.core.errors import ExportError
from pdb_export.core.hashing import hash_buffer_v8, hash_v1
from pdb_export.core.models import DataSymbol, Enumerator, Function, Member, PdbModel, Section, TypeInfo, TypeKind
from pdb_export.core.reader import _decode_type
from pdb_export.core.tpi import NUM_HASH_BUCKETS, TypeTable, lower_types, record_hash

K = TypeKind
SECTIONS = (Section(".data", 0x1000, 0x1000),)


def decode(table: TypeTable, index: int):
    record = table.records[index - 0x1000]
    reader = ByteReader(record)
    length, kind = reader.u16(), reader.u16()
    assert length == len(record) - 2 and len(record) % 4 == 0
    return kind, _decode_type(kind, record[4:])


def lowered(types, data_keys, *, define=True, machine=0x8664, functions=()):
    data = tuple(DataSymbol(f"v{index}", 0x1000 + index, key) for index, key in enumerate(data_keys))
    model = PdbModel(uuid.UUID(int=1), 1, machine, SECTIONS, tuple(functions), data, tuple(types))
    table = TypeTable()
    result = lower_types(model, table, define=define)
    return table, result


def test_table_deduplicates_and_numbers():
    table = TypeTable()
    first = table.add(cv.LF_ARGLIST, bytes(4))
    assert first == 0x1000 and table.add(cv.LF_ARGLIST, bytes(4)) == first
    assert table.add(cv.LF_MODIFIER, bytes(6)) == 0x1001 and len(table) == 2 and table.end == 0x1002
    assert table.record_bytes == sum(len(record) for record in table.records)


def test_table_size_limit(monkeypatch):
    monkeypatch.setattr(tpi, "MAX_TPI_BYTES", 16)
    table = TypeTable()
    table.add(cv.LF_ARGLIST, bytes(4))
    with pytest.raises(ExportError, match="type records exceed"):
        table.add(cv.LF_ARGLIST, bytes(8))


def test_field_list_continuation():
    table = TypeTable()
    member = cv.pad_leaf(cv.LF_MEMBER.to_bytes(2, "little") + b"\x03\x00" + (0x74).to_bytes(4, "little")
                         + cv.encode_numeric(0) + b"m" * 40 + b"\x00")
    head = table.add_fieldlist([member] * 4000)
    segments = [index for index in range(0x1000, table.end) if decode(table, index)[0] == cv.LF_FIELDLIST]
    assert len(segments) == 4 and head == segments[-1]  # 4000 members of 52 bytes; the head is added last
    members = []
    current = head
    while current is not None:
        _, fields = decode(table, current)
        current = None
        for item in fields["members"]:
            if item.kind == cv.LF_INDEX:
                assert item.type_index < head
                current = item.type_index
            else:
                members.append(item)
    assert len(members) == 4000
    assert all(len(record) <= tpi.MAX_FIELDLIST_BYTES for record in table.records)
    assert TypeTable().add_fieldlist([]) == 0x1000  # an empty list is one empty record


def test_record_hashes():
    record = cv.frame_type(cv.LF_STRUCTURE, bytes(16) + b"s\x00")
    assert record_hash(cv.LF_STRUCTURE, record, b"s", 0) == hash_v1(b"s")
    assert record_hash(cv.LF_STRUCTURE, record, b"s", cv.PROP_FWDREF) == hash_buffer_v8(record)
    assert record_hash(cv.LF_STRUCTURE, record, b"s", cv.PROP_SCOPED | cv.PROP_HAS_UNIQUE_NAME,
                       b".?AUs@@") == hash_v1(b".?AUs@@")
    assert record_hash(cv.LF_STRUCTURE, record, b"s", cv.PROP_SCOPED) == hash_buffer_v8(record)
    anonymous = cv.PROP_HAS_UNIQUE_NAME
    assert record_hash(cv.LF_UNION, record, b"<unnamed-tag>", anonymous, b"x") == hash_buffer_v8(record)
    assert record_hash(cv.LF_UNION, record, b"ns::__unnamed", anonymous, b"x") == hash_buffer_v8(record)
    assert record_hash(cv.LF_ENUM, record, b"e", anonymous, b".?AWe@@") == hash_v1(b"e")
    assert record_hash(cv.LF_POINTER, record, None, 0) == hash_buffer_v8(record)


def test_streams_and_hash_stream():
    table = TypeTable()
    for index in range(600):  # 600 records of 24 bytes: crosses one 8 KiB boundary
        table.add(cv.LF_ARGLIST, (4).to_bytes(4, "little") + index.to_bytes(4, "little") + bytes(12))
    stream = table.stream(11)
    reader = ByteReader(stream)
    fields = [reader.u32() for _ in range(5)]
    assert fields == [tpi.TPI_VERSION_V80, tpi.TPI_HEADER_SIZE, 0x1000, 0x1000 + 600, table.record_bytes]
    assert reader.u16() == 11 and reader.u16() == 0xFFFF and reader.u32() == 4 and reader.u32() == NUM_HASH_BUCKETS
    values, index_offset, adjust = (reader.u32(), reader.u32()), (reader.u32(), reader.u32()), (reader.u32(),
                                                                                                reader.u32())
    assert values == (0, 2400) and index_offset == (2400, 16) and adjust == (2400, 0)
    hashes = table.hash_stream()
    assert len(hashes) == 2400 + 16
    assert ByteReader(hashes, 2400).u32() == 0x1000
    # Record 341 (offset 8184) is the first to reach past 8 KiB.
    assert hashes[2408:2416] == (0x1000 + 341).to_bytes(4, "little") + (341 * 24).to_bytes(4, "little")
    assert all(int.from_bytes(hashes[i:i + 4], "little") < NUM_HASH_BUCKETS for i in range(0, 2400, 4))
    empty = TypeTable().stream(None)
    assert len(empty) == tpi.TPI_HEADER_SIZE and empty[20:22] == b"\xff\xff"
    assert TypeTable().stream(11)[20:22] == b"\xff\xff"  # no records: no hash stream


BASICS = [
    (TypeInfo("void", K.VOID, 0, "void"), cv.T_VOID), (TypeInfo("char", K.CHAR, 1, "char"), cv.T_RCHAR),
    (TypeInfo("c2", K.CHAR, 2, "char"), cv.T_SHORT), (TypeInfo("i8", K.SIGNED, 1, "int8_t"), cv.T_CHAR),
    (TypeInfo("u8", K.UNSIGNED, 1, "uint8_t"), cv.T_UCHAR), (TypeInfo("i16", K.SIGNED, 2, "short"), cv.T_SHORT),
    (TypeInfo("u16", K.UNSIGNED, 2, "unsigned short"), cv.T_USHORT), (TypeInfo("int", K.SIGNED, 4, "int"), cv.T_INT4),
    (TypeInfo("uint", K.UNSIGNED, 4, None), cv.T_UINT4), (TypeInfo("long", K.SIGNED, 4, "long"), cv.T_LONG),
    (TypeInfo("ulong", K.UNSIGNED, 4, "unsigned long"), cv.T_ULONG),
    (TypeInfo("ll", K.SIGNED, 4, "long long"), cv.T_INT4), (TypeInfo("i64", K.SIGNED, 8, "int64_t"), cv.T_QUAD),
    (TypeInfo("u64", K.UNSIGNED, 8, "uint64_t"), cv.T_UQUAD), (TypeInfo("i128", K.SIGNED, 16, "x"), cv.T_OCT),
    (TypeInfo("u128", K.UNSIGNED, 16, "x"), cv.T_UOCT), (TypeInfo("b1", K.BOOL, 1, "bool"), cv.T_BOOL08),
    (TypeInfo("b2", K.BOOL, 2, "b"), cv.T_BOOL16), (TypeInfo("b4", K.BOOL, 4, "b"), cv.T_BOOL32),
    (TypeInfo("b8", K.BOOL, 8, "b"), cv.T_BOOL64), (TypeInfo("h", K.FLOAT, 2, "half"), cv.T_REAL16),
    (TypeInfo("f", K.FLOAT, 4, "float"), cv.T_REAL32), (TypeInfo("d", K.FLOAT, 8, "double"), cv.T_REAL64),
    (TypeInfo("ld", K.FLOAT, 10, "long double"), cv.T_REAL80), (TypeInfo("q", K.FLOAT, 16, "q"), cv.T_REAL128),
    (TypeInfo("w8", K.WCHAR, 1, "char8_t"), cv.T_CHAR8), (TypeInfo("w", K.WCHAR, 2, "wchar_t"), cv.T_WCHAR),
    (TypeInfo("w16", K.WCHAR, 2, "char16_t"), cv.T_CHAR16), (TypeInfo("w32", K.WCHAR, 4, "char32_t"), cv.T_CHAR32),
]


def test_basic_types():
    types = [info for info, _ in BASICS]
    table, result = lowered(types, [info.key for info in types])
    for info, expected in BASICS:
        assert result.data_types[info.key] == expected, info.key
    assert len(table) == 0 and result.stats.unsupported == 0


def test_unsupported_basic_sizes_become_byte_arrays():
    types = [TypeInfo("odd", K.SIGNED, 3, "int24_t"), TypeInfo("bigf", K.FLOAT, 12, "f96"),
             TypeInfo("w3", K.WCHAR, 3, "w"), TypeInfo("b3", K.BOOL, 3, "b")]
    table, result = lowered(types, [info.key for info in types])
    assert result.stats.unsupported == 4
    kind, fields = decode(table, result.data_types["odd"])
    assert kind == cv.LF_ARRAY and fields["element"] == cv.T_UCHAR and fields["size"] == 3
    assert fields["index_type"] == cv.T_UQUAD


def test_pointers_modifiers_and_arrays():
    types = [
        TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("int*", K.POINTER, 8, target="int"),
        TypeInfo("int**", K.POINTER, 8, target="int*"), TypeInfo("void*", K.POINTER),
        TypeInfo("lost*", K.POINTER, 8, target="lost"), TypeInfo("int* __ptr32", K.POINTER, 4, target="int"),
        TypeInfo("int cv", K.MODIFIER, target="int", const=True, volatile=True),
        TypeInfo("int[0]", K.ARRAY, 0, target="int", count=0),
        TypeInfo("struct s", K.STRUCT, 4, "s", members=(Member("a", 0, "int"),)),
        TypeInfo("struct s const", K.MODIFIER, target="struct s", const=True),
        TypeInfo("struct s const*", K.POINTER, 8, target="struct s const"),
    ]
    table, result = lowered(types, [info.key for info in types])
    indices = result.data_types
    assert indices["int*"] == 0x0674 and indices["void*"] == 0x0603 and indices["lost*"] == 0x0603
    assert result.stats.unresolved == 1
    kind, fields = decode(table, indices["int**"])
    assert kind == cv.LF_POINTER and fields == {"type": 0x0674, "attributes": cv.PTR_64 | (8 << 13)}
    kind, fields = decode(table, indices["int* __ptr32"])
    assert fields == {"type": cv.T_INT4, "attributes": cv.PTR_NEAR32 | (4 << 13)}
    kind, fields = decode(table, indices["int cv"])
    assert kind == cv.LF_MODIFIER and fields == {"type": cv.T_INT4, "attributes": cv.MOD_CONST | cv.MOD_VOLATILE}
    kind, fields = decode(table, indices["int[0]"])
    assert kind == cv.LF_ARRAY and fields["size"] == 0
    # A pointer refers to the structure's forward reference, through the modifier.
    kind, fields = decode(table, indices["struct s const*"])
    _, modifier = decode(table, fields["type"])
    target_kind, target = decode(table, modifier["type"])
    assert target_kind == cv.LF_STRUCTURE and target["properties"] & cv.PROP_FWDREF and target["name"] == "s"
    kind, fields = decode(table, indices["struct s const"])
    _, definition = decode(table, fields["type"])
    assert not definition["properties"] & cv.PROP_FWDREF and definition["size"] == 4


def test_x86_pointers_and_arrays():
    types = [TypeInfo("char", K.CHAR, 1, "char"), TypeInfo("char*", K.POINTER, 4, target="char"),
             TypeInfo("char[2]", K.ARRAY, 2, target="char", count=2)]
    table, result = lowered(types, ["char*", "char[2]"], machine=0x14C)
    assert result.data_types["char*"] == 0x0470
    assert decode(table, result.data_types["char[2]"])[1]["index_type"] == cv.T_ULONG


def test_functions():
    types = [
        TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("void", K.VOID, 0, "void"),
        TypeInfo("f1", K.FUNCTION, target="int", params=("int", "void")),
        TypeInfo("f2", K.FUNCTION, params=("int",), variadic=True, calling_convention="fastcall"),
        TypeInfo("f3", K.FUNCTION, calling_convention="thiscall"),
        TypeInfo("f4", K.FUNCTION, calling_convention="vectorcall"),
        TypeInfo("f5", K.FUNCTION, calling_convention="cdecl"),
    ]
    functions = [Function(f"fn{index}", 0x1000 + index, 1, key) for index, key in
                 enumerate(["f1", "f2", "f3", "f4", "f5", "f1", "nothing", "int"])]
    table, result = lowered(types, [], functions=functions)
    kind, fields = decode(table, result.function_types["f1"])
    assert kind == cv.LF_PROCEDURE and fields["returns"] == cv.T_INT4 and fields["count"] == 1
    assert decode(table, fields["arglist"])[1]["types"] == (cv.T_INT4,)
    assert result.function_params["f1"] == [cv.T_INT4]
    kind, fields = decode(table, result.function_types["f2"])
    assert fields["convention"] == cv.CALL_NEAR_FAST and fields["returns"] == cv.T_VOID
    assert decode(table, fields["arglist"])[1]["types"] == (cv.T_INT4, cv.T_NOTYPE)
    assert result.function_params["f2"] == [cv.T_INT4]
    assert decode(table, result.function_types["f3"])[1]["convention"] == cv.CALL_THISCALL
    assert decode(table, result.function_types["f4"])[1]["convention"] == cv.CALL_NEAR_VECTOR
    assert decode(table, result.function_types["f5"])[1]["convention"] == cv.CALL_NEAR_C
    assert result.function_types["nothing"] == cv.T_NOTYPE and result.function_types["int"] == cv.T_NOTYPE
    assert result.stats.unresolved == 2


def test_aggregates_enums_and_typedefs():
    types = [
        TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("uint8_t", K.UNSIGNED, 1, "uint8_t"),
        TypeInfo("struct big", K.STRUCT, 0x10000, "big", members=(Member("tail", 0xFFFC, "int"),)),
        TypeInfo("union u", K.UNION, 4, "u", members=(Member("a", 0, "int"), Member("b", 0, "int", 4, 2))),
        TypeInfo("enum e", K.ENUM, 1, "e", target="uint8_t", enumerators=(Enumerator("A", 1),)),
        TypeInfo("enum e2", K.ENUM, 2, "e2", target="struct big"),
        TypeInfo("enum e8", K.ENUM, 8, "e8"),
        TypeInfo("enum fwd", K.ENUM, 4, "fwd", declaration=True),
        TypeInfo("union fwd", K.UNION, name="ufwd", declaration=True),
        TypeInfo("class c", K.CLASS, 8, "c", members=(Member(None, 0, "struct big", base_class=True),)),
        TypeInfo("enum <anon>", K.ENUM, 4, "<unnamed-tag>", anonymous=True, enumerators=(Enumerator("Z", 0),)),
        TypeInfo("t1", K.TYPEDEF, name="t1", target="t2"), TypeInfo("t2", K.TYPEDEF, name="t2", target="t1"),
        TypeInfo("same", K.TYPEDEF, name="u", target="union u"),
    ]
    keys = ["struct big", "union u", "enum e", "enum e2", "enum e8", "enum fwd", "union fwd", "class c",
            "enum <anon>", "t1"]
    table, result = lowered(types, keys)
    _, big = decode(table, result.data_types["struct big"])
    assert big["size"] == 0x10000 and big["count"] == 1
    _, union = decode(table, result.data_types["union u"])
    assert union["count"] == 2 and union["size"] == 4
    _, enum = decode(table, result.data_types["enum e"])
    assert enum["underlying"] == cv.T_UCHAR and enum["count"] == 1
    assert decode(table, result.data_types["enum e2"])[1]["underlying"] == cv.T_SHORT
    assert decode(table, result.data_types["enum e8"])[1]["underlying"] == cv.T_QUAD
    _, forward = decode(table, result.data_types["enum fwd"])
    assert forward["properties"] == cv.PROP_FWDREF and forward["underlying"] == cv.T_INT4
    kind, forward = decode(table, result.data_types["union fwd"])
    assert kind == cv.LF_UNION and forward["properties"] == cv.PROP_FWDREF and forward["name"] == "ufwd"
    kind, klass = decode(table, result.data_types["class c"])
    assert kind == cv.LF_CLASS
    assert decode(table, klass["field"])[1]["members"][0].kind == cv.LF_BCLASS
    assert decode(table, result.data_types["enum <anon>"])[1]["name"] == "<unnamed-tag>"
    assert result.data_types["t1"] == cv.T_NOTYPE and result.stats.cycles == 1
    udts = dict(result.udts)
    assert udts["big"] == result.data_types["struct big"] and udts["u"] == result.data_types["union u"]
    assert "fwd" not in udts and "<unnamed-tag>" not in udts and "t1" not in udts
    assert sum(1 for name, _ in result.udts if name == "u") == 1  # the typedef "u" repeats the union: written once


def test_enumerations_take_their_integer_type_through_typedefs():
    types = [TypeInfo("unsigned int", K.UNSIGNED, 4, "unsigned int"),
             TypeInfo("uint32_t", K.TYPEDEF, name="uint32_t", target="unsigned int"),
             TypeInfo("UINT", K.TYPEDEF, name="UINT", target="uint32_t"),
             TypeInfo("uint32_t const", K.MODIFIER, target="UINT", const=True),
             TypeInfo("A", K.TYPEDEF, name="A", target="B"), TypeInfo("B", K.TYPEDEF, name="B", target="A"),
             TypeInfo("enum e", K.ENUM, 4, "e", target="uint32_t", enumerators=(Enumerator("X", 1),)),
             TypeInfo("enum chain", K.ENUM, 4, "chain", target="uint32_t const"),
             TypeInfo("enum cycle", K.ENUM, 2, "cycle", target="A"),
             TypeInfo("enum gone", K.ENUM, 8, "gone", target="missing"),
             TypeInfo("int24_t", K.SIGNED, 3, "int24_t"), TypeInfo("enum odd", K.ENUM, 4, "odd", target="int24_t")]
    keys = ("enum e", "enum chain", "enum cycle", "enum gone", "enum odd")
    table, result = lowered(types, keys)
    underlying = {key: decode(table, result.data_types[key])[1]["underlying"] for key in keys}
    # The typedef's (unsigned) integer type, not the signed integer of the enumeration's size; an integer type
    # with no simple type of its size (or none at all) falls back to the latter.
    assert underlying == {"enum e": cv.T_UINT4, "enum chain": cv.T_UINT4, "enum cycle": cv.T_SHORT,
                          "enum gone": cv.T_QUAD, "enum odd": cv.T_INT4}
    table, result = lowered(types, ["enum e"], define=False)
    _, forward = decode(table, result.data_types["enum e"])
    assert forward["properties"] == cv.PROP_FWDREF and forward["underlying"] == cv.T_UINT4  # in its forward reference


def test_self_containing_and_deep_types():
    chain = [TypeInfo(f"t{index}", K.TYPEDEF, name=f"t{index}", target=f"t{index + 1}") for index in range(80)]
    chain.append(TypeInfo("t80", K.SIGNED, 4, "int"))
    loop = TypeInfo("struct loop", K.STRUCT, 4, "loop", members=(Member("me", 0, "struct loop"),))
    table, result = lowered(chain + [loop], ["t0", "struct loop"])
    assert result.data_types["t0"] == cv.T_NOTYPE and result.stats.too_deep == 1
    _, fields = decode(table, result.data_types["struct loop"])
    member = decode(table, fields["field"])[1]["members"][0]
    assert decode(table, member.type_index)[1]["properties"] & cv.PROP_FWDREF  # by value of itself: forward ref


def test_prototype_level_does_not_define():
    types = [TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct s", K.STRUCT, 4, "s", members=(Member("a", 0, "int"),)),
             TypeInfo("enum e", K.ENUM, 4, "e", enumerators=(Enumerator("A", 1),)),
             TypeInfo("enum <anon>", K.ENUM, 4, "<unnamed-tag>", anonymous=True, enumerators=(Enumerator("B", 2),))]
    table, result = lowered(types, ["struct s", "enum e", "enum <anon>"], define=False)
    assert decode(table, result.data_types["struct s"])[1]["properties"] == cv.PROP_FWDREF
    assert decode(table, result.data_types["enum e"])[1]["properties"] == cv.PROP_FWDREF
    assert decode(table, result.data_types["enum <anon>"])[1]["count"] == 1  # anonymous: always described
    assert result.udts == []


def test_long_names_are_cut():
    types = [TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct long", K.STRUCT, 4, "n" * 5000, members=(Member("m" * 5000, 0, "int"),))]
    table, result = lowered(types, ["struct long"])
    assert result.stats.names_cut == 2  # the definition's name and its member's (S_UDT names are the writer's)


def test_bitfields_that_overflow_their_unit_are_written_as_the_whole_type():
    types = [TypeInfo("uint8_t", K.UNSIGNED, 1, "uint8_t"), TypeInfo("BYTE", K.TYPEDEF, name="BYTE", target="uint8_t"),
             TypeInfo("BYTE const", K.MODIFIER, target="BYTE", const=True),
             TypeInfo("A", K.TYPEDEF, name="A", target="B"), TypeInfo("B", K.TYPEDEF, name="B", target="A"),
             TypeInfo("struct opaque", K.STRUCT, name="opaque", declaration=True),
             TypeInfo("struct bits", K.STRUCT, 8, "bits", members=(
                 Member("fits", 0, "BYTE const", 4, 4), Member("over", 1, "BYTE const", 8, 4),
                 Member("cycle", 2, "A", 3, 0), Member("unknown", 3, "missing", 3, 0),
                 Member("sizeless", 4, "struct opaque", 3, 0)))]
    table, result = lowered(types, ["struct bits"])
    _, fields = decode(table, result.data_types["struct bits"])
    members = {member.name: member.type_index for member in decode(table, fields["field"])[1]["members"]}
    assert decode(table, members["fits"])[0] == cv.LF_BITFIELD
    assert decode(table, members["over"])[0] == cv.LF_MODIFIER  # the whole BYTE const, not a bit-field
    for name in ("cycle", "unknown", "sizeless"):  # unit size unknown: written as given
        assert decode(table, members[name])[0] == cv.LF_BITFIELD
    assert result.stats.unsupported == 1


# -- named types are never nested: the forward-reference rule ---------------------------------------------------


def forward(table: TypeTable, index: int) -> tuple[int, str]:
    """``(kind, name)`` of the forward reference at ``index`` (asserting that is what it is)."""
    kind, fields = decode(table, index)
    assert kind in cv.TAG_LEAVES and fields["properties"] & cv.PROP_FWDREF, (hex(index), kind, fields)
    return kind, fields["name"]


def definitions(table: TypeTable) -> Counter:
    """How many definitions (records with members, not forward references) each name has."""
    found: Counter = Counter()
    for index in range(0x1000, table.end):
        kind, fields = decode(table, index)
        if kind in cv.TAG_LEAVES and not fields["properties"] & cv.PROP_FWDREF:
            found[fields["name"]] += 1
    return found


def test_every_position_inside_a_type_names_a_named_type_by_its_forward_reference():
    """Member, base class, typedef and modifier on the way, array element, pointer target, function parameter and
    return type: a named structure, class, union or enumeration in any of them is its forward reference; each is
    defined once, from the top level."""
    types = [
        TypeInfo("int", K.SIGNED, 4, "int"),
        TypeInfo("struct s", K.STRUCT, 4, "s", members=(Member("a", 0, "int"),)),
        TypeInfo("union u", K.UNION, 4, "u", members=(Member("i", 0, "int"),)),
        TypeInfo("class c", K.CLASS, 4, "c", members=(Member("b", 0, "int"),)),
        TypeInfo("enum e", K.ENUM, 4, "e", target="int", enumerators=(Enumerator("A", 1),)),
        TypeInfo("s_t", K.TYPEDEF, name="s_t", target="struct s"),
        TypeInfo("struct s const", K.MODIFIER, target="s_t", const=True),
        TypeInfo("struct s[2]", K.ARRAY, 8, target="struct s", count=2),
        TypeInfo("union u*", K.POINTER, 8, target="union u"),
        TypeInfo("void(struct s, enum e)", K.FUNCTION, params=("struct s", "enum e")),
        TypeInfo("class c()", K.FUNCTION, target="class c"),
        TypeInfo("void(*)(struct s, enum e)", K.POINTER, 8, target="void(struct s, enum e)"),
        TypeInfo("class c(*)()", K.POINTER, 8, target="class c()"),
        TypeInfo("struct holder", K.STRUCT, 64, "holder", members=(
            Member(None, 0, "class c", base_class=True), Member("value", 4, "struct s"), Member("named", 8, "s_t"),
            Member("constant", 12, "struct s const"), Member("array", 16, "struct s[2]"),
            Member("pointer", 24, "union u*"), Member("taker", 32, "void(*)(struct s, enum e)"),
            Member("maker", 40, "class c(*)()"), Member("choice", 48, "enum e"))),
    ]
    functions = [Function("take", 0x1000, 1, "void(struct s, enum e)"), Function("make", 0x1001, 1, "class c()")]
    table, result = lowered(types, ["struct holder"], functions=functions)
    _, holder = decode(table, result.data_types["struct holder"])
    members = decode(table, holder["field"])[1]["members"]
    assert [member.kind for member in members] == [cv.LF_BCLASS] + [cv.LF_MEMBER] * 8
    base, value, named, constant, array, pointer, taker, maker, choice = (member.type_index for member in members)
    assert forward(table, base) == (cv.LF_CLASS, "c")
    assert forward(table, value) == forward(table, named) == (cv.LF_STRUCTURE, "s")
    assert forward(table, decode(table, constant)[1]["type"]) == (cv.LF_STRUCTURE, "s")
    assert forward(table, decode(table, array)[1]["element"]) == (cv.LF_STRUCTURE, "s")
    assert forward(table, decode(table, pointer)[1]["type"]) == (cv.LF_UNION, "u")
    procedure = decode(table, decode(table, taker)[1]["type"])[1]
    assert [forward(table, index) for index in decode(table, procedure["arglist"])[1]["types"]] == [
        (cv.LF_STRUCTURE, "s"), (cv.LF_ENUM, "e")]
    assert forward(table, decode(table, decode(table, maker)[1]["type"])[1]["returns"]) == (cv.LF_CLASS, "c")
    assert forward(table, choice) == (cv.LF_ENUM, "e")
    # The functions' own prototypes (top level) name them the same way; their parameter records hold definitions.
    take = decode(table, result.function_types["void(struct s, enum e)"])[1]
    assert decode(table, take["arglist"])[1]["types"] == decode(table, procedure["arglist"])[1]["types"]
    assert forward(table, decode(table, result.function_types["class c()"])[1]["returns"]) == (cv.LF_CLASS, "c")
    assert [decode(table, index)[1]["properties"] & cv.PROP_FWDREF for index in
            result.function_params["void(struct s, enum e)"]] == [0, 0]
    assert definitions(table) == {"s": 1, "u": 1, "c": 1, "e": 1, "holder": 1}
    assert result.stats == tpi.LoweringStats()


def test_a_named_type_past_the_depth_limit_is_still_named():
    """Anonymous structures nested 65 deep, the last holding a named one: the depth limit cuts nothing, since the
    named structure is its forward reference however deep it is reached."""
    types = [TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct s", K.STRUCT, 4, "s", members=(Member("a", 0, "int"),)),
             TypeInfo("anon64", K.STRUCT, 4, "<unnamed-tag>", anonymous=True, members=(Member("tail", 0, "struct s"),))]
    for depth in range(63, -1, -1):
        types.append(TypeInfo(f"anon{depth}", K.STRUCT, 4, "<unnamed-tag>", anonymous=True,
                              members=(Member("inner", 0, f"anon{depth + 1}"),)))
    table, result = lowered(types, ["anon0"])
    index = result.data_types["anon0"]
    for _ in range(65):
        index = decode(table, decode(table, index)[1]["field"])[1]["members"][0].type_index
    assert forward(table, index) == (cv.LF_STRUCTURE, "s")
    assert result.stats.too_deep == 0 and definitions(table)["s"] == 1


def test_a_definition_does_not_depend_on_the_path_that_asked_for_it():
    """``typedef struct node T; struct node { T *next; }`` with a variable of type ``T``: the variable asks for the
    structure through the typedef, but the structure's definition still holds a pointer to itself."""
    types = [TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("T", K.TYPEDEF, name="T", target="struct node"),
             TypeInfo("T*", K.POINTER, 8, target="T"),
             TypeInfo("struct node", K.STRUCT, 16, "node", members=(Member("next", 0, "T*"), Member("v", 8, "int")))]
    table, result = lowered(types, ["T"])
    kind, node = decode(table, result.data_types["T"])
    assert kind == cv.LF_STRUCTURE and not node["properties"] & cv.PROP_FWDREF
    next_member = decode(table, node["field"])[1]["members"][0]
    assert forward(table, decode(table, next_member.type_index)[1]["type"]) == (cv.LF_STRUCTURE, "node")
    assert result.stats.cycles == 0 and dict(result.udts) == {"T": result.data_types["T"],
                                                             "node": result.data_types["T"]}


def _index_calls():
    """``(function, called method, reference argument)`` of every place tpi.py asks the lowering for a type index or
    to describe a type."""
    tree = ast.parse(inspect.getsource(tpi))
    sites = []
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue
        for node in ast.walk(function):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("index", "_lower") and isinstance(node.func.value, ast.Name)):
                continue
            if node.func.attr == "_lower":
                reference = ast.unparse(node.args[2])
            else:
                given = [ast.unparse(keyword.value) for keyword in node.keywords if keyword.arg == "reference"]
                reference = given[0] if given else "root"
            sites.append((function.name, node.func.attr, reference))
    return sorted(sites)


def test_every_lowering_call_site_is_accounted_for():
    """The inventory of call sites.  Inside a type every position passes ``reference=True`` (a named type there is
    its forward reference); a typedef or modifier passes on what its own position asked for; only the symbols'
    own types (lower_types) ask for definitions, and _define lowers each from depth 0.  A new call site changes
    this list and must be checked against the rule."""
    assert _index_calls() == sorted([
        ("_lower", "index", "reference"),  # a typedef: what its position asked for
        ("_lower", "index", "reference"),  # const and volatile: likewise
        ("_lower", "index", "True"),  # an array's element
        ("_pointer", "index", "True"),  # a pointer's target
        ("_function", "index", "True"),  # a function's return type
        ("_function", "index", "True"),  # a function's parameters
        ("_aggregate", "index", "True"),  # members and base classes
        ("index", "_lower", "reference"),  # a type that is not a named aggregate, described in place
        ("_define", "_lower", "False"),  # a named aggregate's definition, from depth 0
        ("lower_types", "index", "root"),  # the functions' prototypes
        ("lower_types", "index", "root"),  # their parameter records
        ("lower_types", "index", "root"),  # the variables' types
        ("lower_types", "index", "root"),  # every named type's definition and typedef record
    ])


# -- types described in place do not depend on the path or the order ------------------------------------------------

#: Field names of a decoded record that hold type indices.
_INDEX_FIELDS = ("type", "element", "returns", "arglist", "field", "underlying", "class", "this")


def shape(table: TypeTable, index: int, memo: dict[int, object]) -> object:
    """What a type index describes, whatever its number: simple indices as they are, records as their kind and fields
    with every type index they hold replaced by its shape."""
    if index < 0x1000:
        return index
    if index not in memo:
        kind, fields = decode(table, index)
        described = dict(fields)
        for name in _INDEX_FIELDS:
            if name in described:
                described[name] = shape(table, described[name], memo)
        if "types" in described:
            described["types"] = tuple(shape(table, item, memo) for item in described["types"])
        if "members" in described:
            described["members"] = tuple((member.kind, member.name, shape(table, member.type_index, memo),
                                          member.offset, member.value) for member in described["members"])
        memo[index] = (kind, tuple(sorted(described.items(), key=lambda item: item[0])))
    return memo[index]


def nesting(table: TypeTable, index: int, memo: dict[int, int]) -> int:
    """How many levels of types described in place ``index`` nests (a forward reference or simple type: none)."""
    if index < 0x1000:
        return 0
    if index not in memo:
        kind, fields = decode(table, index)
        if kind in cv.TAG_LEAVES and fields["properties"] & cv.PROP_FWDREF:
            memo[index] = 0
            return 0
        children = [fields[name] for name in _INDEX_FIELDS if name in fields]
        children += list(fields.get("types", ())) + [member.type_index for member in fields.get("members", ())]
        level = 0 if kind in (cv.LF_FIELDLIST, cv.LF_ARGLIST) else 1
        memo[index] = level + max((nesting(table, child, memo) for child in children), default=0)
    return memo[index]


def in_place_graph() -> list[TypeInfo]:
    """Anonymous structures, pointers, typedefs, arrays and function types in long chains (longer and shorter than
    MAX_TYPE_DEPTH), crossing each other and ending in named types, with cycles through typedefs and pointers."""
    types = [TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct named", K.STRUCT, 4, "named", members=(Member("a", 0, "int"),))]
    for number in range(100):  # A0 holds A1 by value ... A99 holds an int and the named structure
        inner = [Member("inner", 4, f"A{number + 1}")] if number < 99 else [Member("tail", 4, "struct named")]
        types.append(TypeInfo(f"A{number}", K.STRUCT, 4 * (101 - number), "<unnamed-tag>", anonymous=True,
                              members=(Member("v", 0, "int"), *inner)))
    for number in range(90):  # P0 -> P1 -> ... -> P89 -> A40
        types.append(TypeInfo(f"P{number}", K.POINTER, 8, target=f"P{number + 1}" if number < 89 else "A40"))
    for number in range(80):  # T0 is T1 ... T79 is A70[2]
        types.append(TypeInfo(f"T{number}", K.TYPEDEF, name=f"T{number}",
                              target=f"T{number + 1}" if number < 79 else "A70[2]"))
    types.append(TypeInfo("A70[2]", K.ARRAY, 2 * 4 * 31, target="A70", count=2))
    types.append(TypeInfo("f", K.FUNCTION, target="P30", params=("A20", "T60", "struct named")))
    types.append(TypeInfo("f*", K.POINTER, 8, target="f"))
    types.append(TypeInfo("X", K.TYPEDEF, name="X", target="Y"))
    types.append(TypeInfo("Y", K.TYPEDEF, name="Y", target="X"))
    types.append(TypeInfo("C", K.STRUCT, 16, "<unnamed-tag>", anonymous=True,  # C holds a C_t *, and C_t is C
                          members=(Member("next", 0, "C_t*"), Member("deep", 8, "P10"))))
    types.append(TypeInfo("C_t", K.TYPEDEF, name="C_t", target="C"))
    types.append(TypeInfo("C_t*", K.POINTER, 8, target="C_t"))
    types.append(TypeInfo("self*", K.POINTER, 8, target="self*"))
    return types


def test_types_described_in_place_do_not_depend_on_the_order_or_the_path():
    """The same graph lowered with its symbols and types in many orders: every symbol's type describes the same thing,
    the same typedef records are written and the same counts are reported, and no description nests deeper than the
    limit.  (A description cut by the depth limit or a cycle on one path used to be kept and reused on every other.)"""
    import random

    types = in_place_graph()
    keys = [info.key for info in types if info.key not in ("int", "struct named")]
    rng = random.Random(7)
    expected = None
    for attempt in range(12):
        order = list(keys)
        if attempt == 1:
            order.reverse()
        elif attempt > 1:
            rng.shuffle(order)
        shuffled = list(types)
        rng.shuffle(shuffled)
        functions = [Function(f"fn{number}", 0x1000 + number, 1, "f") for number in range(attempt % 3)]
        table, result = lowered(shuffled, order, functions=functions)
        memo: dict[int, object] = {}
        described = {key: shape(table, result.data_types[key], memo) for key in keys}
        udts = sorted((name, repr(shape(table, index, memo))) for name, index in result.udts)
        stats = (result.stats.too_deep, result.stats.cycles, result.stats.unresolved, result.stats.unsupported)
        depths: dict[int, int] = {}
        assert all(nesting(table, index, depths) <= tpi.MAX_TYPE_DEPTH + 1 for index in result.data_types.values())
        if expected is None:
            expected = (described, udts, stats)
            continue
        assert described == expected[0], attempt
        assert udts == expected[1], attempt
        assert stats == expected[2], attempt
    described, _, (too_deep, cycles, _, _) = expected
    assert cycles == 3 and too_deep >= 1  # X and Y, C and C_t (through its pointer), the pointer to itself
    # A99 is 1 level high, A36 64: A35 holds it as no type, so A35 is 1 level high again, and A0 36 (it is described
    # as A35, nested 35 deep).  The pointers: P89 is 61 levels high (it points at A40, 60), P86 64, so P85 and P20
    # are void * and P0 points 20 deep to a void *.
    def inner(key: str) -> object:
        """The shape of the member ``inner`` of the anonymous structure ``key``."""
        members = dict(dict(described[key][1])["field"][1])["members"]
        return next(member[2] for member in members if member[1] == "inner")

    assert inner("A35") == cv.T_NOTYPE and inner("A36") == described["A37"] and inner("A0") == described["A1"]
    assert described["A36"] == shape(*_alone(types, "A36")) and described["P86"] == shape(*_alone(types, "P86"))
    assert described["P85"] == described["P20"] == 0x0603 and described["P86"] != 0x0603
    pointer, depth = described["P0"], 0
    while pointer != 0x0603:
        pointer, depth = dict(pointer[1])["type"], depth + 1
    assert depth == 20


def _alone(types: list[TypeInfo], key: str) -> tuple[TypeTable, int, dict]:
    """The table, index and an empty memo of ``key`` lowered on its own."""
    table, result = lowered(types, [key], define=False)
    return table, result.data_types[key], {}


def test_cycles_of_types_described_in_place():
    """A typedef cycle is no type; a structure that points at itself through a typedef holds a void *, as does a
    pointer to itself; each cycle is counted once, whichever of its types is asked for first."""
    types = in_place_graph()
    table, result = lowered(types, ["X", "Y", "C", "C_t", "C_t*", "self*"])
    data = result.data_types
    assert data["X"] == data["Y"] == cv.T_NOTYPE
    kind, fields = decode(table, data["C"])
    members = decode(table, fields["field"])[1]["members"]
    assert kind == cv.LF_STRUCTURE and members[0].type_index == 0x0603  # void * (64-bit)
    assert data["C_t"] == data["C"] and data["C_t*"] == data["self*"] == 0x0603
    assert result.stats.cycles == 3


@pytest.mark.parametrize("seed", range(4))
def test_random_graphs_of_types_described_in_place_do_not_depend_on_the_order(seed):
    """Random graphs of anonymous structures, pointers, typedefs, modifiers, arrays and function types, with cycles of
    every kind and chains past the depth limit: the same descriptions and counts in every order, never nested deeper
    than the limit."""
    import random

    rng = random.Random(seed)
    count = 160
    keys = [f"n{number}" for number in range(count)]
    types = [TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct named", K.STRUCT, 4, "named", members=(Member("a", 0, "int"),))]

    def target(number: int) -> str:
        roll = rng.random()
        if roll < 0.1:
            return rng.choice(("int", "struct named", "missing"))
        if roll < 0.3:
            return keys[rng.randrange(count)]  # anywhere: cycles
        return keys[min(count - 1, number + 1 + rng.randrange(3))]  # mostly further down: long chains

    for number, key in enumerate(keys):
        kind = rng.choice((K.STRUCT, K.POINTER, K.TYPEDEF, K.MODIFIER, K.ARRAY, K.FUNCTION))
        if kind is K.STRUCT:
            members = tuple(Member(f"m{index}", 4 * index, target(number)) for index in range(1 + rng.randrange(3)))
            types.append(TypeInfo(key, K.STRUCT, 16, "<unnamed-tag>", anonymous=True, members=members))
        elif kind is K.FUNCTION:
            types.append(TypeInfo(key, K.FUNCTION, target=target(number),
                                  params=tuple(target(number) for _ in range(rng.randrange(3)))))
        elif kind is K.TYPEDEF:
            types.append(TypeInfo(key, K.TYPEDEF, name=key, target=target(number)))
        elif kind is K.MODIFIER:
            types.append(TypeInfo(key, K.MODIFIER, target=target(number), const=True))
        elif kind is K.ARRAY:
            types.append(TypeInfo(key, K.ARRAY, 8, target=target(number), count=2))
        else:
            types.append(TypeInfo(key, K.POINTER, 8, target=target(number)))
    expected = None
    for attempt in range(6):
        order, shuffled = list(keys), list(types)
        rng.shuffle(order)
        rng.shuffle(shuffled)
        table, result = lowered(shuffled, order)
        memo: dict[int, object] = {}
        found = ({key: shape(table, result.data_types[key], memo) for key in keys},
                 sorted((name, repr(shape(table, index, memo))) for name, index in result.udts),
                 (result.stats.too_deep, result.stats.cycles, result.stats.unresolved))
        depths: dict[int, int] = {}
        assert all(nesting(table, index, depths) <= tpi.MAX_TYPE_DEPTH + 1 for index in result.data_types.values())
        if expected is None:
            expected = found
        assert found == expected, attempt
