"""Shared synthetic models for the core tests (every type kind, functions, variables and sections)."""

from __future__ import annotations

import uuid

from pdb_export.core.models import DataSymbol, Enumerator, Function, Member, PdbModel, Section, TypeInfo, TypeKind

GUID = uuid.UUID("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
K = TypeKind
SECTIONS = (
    Section(".text", 0x1000, 0x800, 0x60000020),
    Section(".rdata", 0x2000, 0x400, 0x40000040),
    Section(".data", 0x3000, 0x200, 0xC0000040),
)


def sample_types(pointer: int = 8) -> list[TypeInfo]:
    """A type graph with every kind: basic types, pointers, modifiers, arrays, functions, aggregates, enums."""
    return [
        TypeInfo("int", K.SIGNED, 4, "int"),
        TypeInfo("long", K.SIGNED, 4, "long"),
        TypeInfo("unsigned long", K.UNSIGNED, 4, "unsigned long"),
        TypeInfo("unsigned int", K.UNSIGNED, 4, "unsigned int"),
        TypeInfo("char", K.CHAR, 1, "char"),
        TypeInfo("int8_t", K.SIGNED, 1, "int8_t"),
        TypeInfo("uint8_t", K.UNSIGNED, 1, "uint8_t"),
        TypeInfo("short", K.SIGNED, 2, "short"),
        TypeInfo("uint16_t", K.UNSIGNED, 2, "uint16_t"),
        TypeInfo("int64_t", K.SIGNED, 8, "int64_t"),
        TypeInfo("uint64_t", K.UNSIGNED, 8, "uint64_t"),
        TypeInfo("int128_t", K.SIGNED, 16, "int128_t"),
        TypeInfo("bool", K.BOOL, 1, "bool"),
        TypeInfo("float", K.FLOAT, 4, "float"),
        TypeInfo("double", K.FLOAT, 8, "double"),
        TypeInfo("long double", K.FLOAT, 10, "long double"),
        TypeInfo("wchar_t", K.WCHAR, 2, "wchar_t"),
        TypeInfo("char16_t", K.WCHAR, 2, "char16_t"),
        TypeInfo("char32_t", K.WCHAR, 4, "char32_t"),
        TypeInfo("void", K.VOID, 0, "void"),
        TypeInfo("int24_t", K.SIGNED, 3, "int24_t"),
        TypeInfo("char const", K.MODIFIER, target="char", const=True),
        TypeInfo("char const*", K.POINTER, pointer, target="char const"),
        TypeInfo("char*", K.POINTER, pointer, target="char"),
        TypeInfo("char**", K.POINTER, pointer, target="char*"),
        TypeInfo("void*", K.POINTER, pointer),
        TypeInfo("int volatile", K.MODIFIER, target="int", volatile=True),
        TypeInfo("int[4]", K.ARRAY, 16, target="int", count=4),
        TypeInfo("int[2][3]", K.ARRAY, 24, target="int[3]", count=2),
        TypeInfo("int[3]", K.ARRAY, 12, target="int", count=3),
        TypeInfo("struct point", K.STRUCT, 8, "point", members=(Member("x", 0, "int"), Member("y", 4, "int"))),
        TypeInfo("struct point*", K.POINTER, pointer, target="struct point"),
        TypeInfo("struct node", K.STRUCT, 2 * pointer, "node", members=(
            Member("next", 0, "struct node*"), Member("value", pointer, "int"))),
        TypeInfo("struct node*", K.POINTER, pointer, target="struct node"),
        TypeInfo("struct flags", K.STRUCT, 8, "flags", members=(
            Member("a", 0, "unsigned int", 3, 0), Member("b", 0, "unsigned int", 5, 3),
            Member("c", 0, "unsigned int", 1, 8), Member("d", 4, "int"))),
        TypeInfo("union number", K.UNION, 8, "number", members=(
            Member("i", 0, "int"), Member("f", 0, "float"), Member("raw", 0, "uint8_t[8]"))),
        TypeInfo("uint8_t[8]", K.ARRAY, 8, target="uint8_t", count=8),
        TypeInfo("class shape", K.CLASS, 16, "shape", members=(
            Member(None, 0, "struct point", base_class=True), Member("radius", 8, "double"))),
        TypeInfo("enum color", K.ENUM, 4, "color", target="int", enumerators=(
            Enumerator("RED", 1), Enumerator("BLUE", 40), Enumerator("NEG", -3), Enumerator("BIG", 0x12345678))),
        TypeInfo("enum small", K.ENUM, 1, "small", target="uint8_t", enumerators=(Enumerator("ONE", 1),)),
        TypeInfo("struct opaque", K.STRUCT, name="opaque", declaration=True),
        TypeInfo("struct opaque*", K.POINTER, pointer, target="struct opaque"),
        TypeInfo("enum later", K.ENUM, 4, "later", declaration=True),
        TypeInfo("struct packed", K.STRUCT, 5, "packed", packed=True, members=(
            Member("tag", 0, "char"), Member("value", 1, "int"))),
        TypeInfo("struct <anon> #1", K.STRUCT, 4, "<unnamed-tag>", anonymous=True, members=(Member("inner", 0, "int"),)),
        TypeInfo("struct holder", K.STRUCT, 4, "holder", members=(Member("anon", 0, "struct <anon> #1"),)),
        TypeInfo("point_t", K.TYPEDEF, name="point_t", target="struct point"),
        TypeInfo("DWORD", K.TYPEDEF, name="DWORD", target="unsigned long"),
        TypeInfo("int(int, int)", K.FUNCTION, target="int", params=("int", "int")),
        TypeInfo("char const*(char const*)", K.FUNCTION, target="char const*", params=("char const*",)),
        TypeInfo("void(struct point*, int)", K.FUNCTION, params=("struct point*", "int")),
        TypeInfo("int(int, ...) __stdcall", K.FUNCTION, target="int", params=("int",), variadic=True,
                 calling_convention="stdcall"),
        TypeInfo("void(void)", K.FUNCTION, params=("void",)),
        TypeInfo("int(*)(int, int)", K.POINTER, pointer, target="int(int, int)"),
        TypeInfo("missing*", K.POINTER, pointer, target="missing"),
    ]


def sample_functions() -> list[Function]:
    return [
        Function("add", 0x1000, 0x20, "int(int, int)", param_names=("a", "b")),
        Function("Greeter::greet", 0x1020, 0x30, "char const*(char const*)", public_name="?greet@Greeter@@QEAAPEBDPEBD@Z",
                 param_names=("who",)),
        Function("move", 0x1050, 0x10, "void(struct point*, int)"),
        Function("sum", 0x1060, 0x40, "int(int, ...) __stdcall", param_names=("count",)),
        Function("helper", 0x10A0, 0x10, "void(void)", local=True),
        Function("fatal", 0x10B0, 0x10, noreturn=True),
        Function("unknown_type", 0x10C0, 0x10, "not a type"),
        Function("data_typed", 0x10D0, 0x10, "int"),
        Function("too_long", 0x17F0, 0x100),
    ]


def sample_data() -> list[DataSymbol]:
    return [
        DataSymbol("g_counter", 0x3000, "int"),
        DataSymbol("g_origin", 0x3008, "point_t"),
        DataSymbol("g_head", 0x3010, "struct node"),
        DataSymbol("g_flags", 0x3020, "struct flags"),
        DataSymbol("g_number", 0x3028, "union number"),
        DataSymbol("g_color", 0x3030, "enum color"),
        DataSymbol("g_table", 0x3040, "int[2][3]"),
        DataSymbol("g_message", 0x2000, "char const*"),
        DataSymbol("g_shape", 0x3060, "class shape"),
        DataSymbol("g_static", 0x3070, "DWORD", local=True),
        DataSymbol("g_untyped", 0x3080),
        DataSymbol("g_opaque", 0x3088, "struct opaque*"),
        DataSymbol("g_callback", 0x3090, "int(*)(int, int)"),
        DataSymbol("g_holder", 0x3098, "struct holder"),
        DataSymbol("g_odd", 0x30A0, "int24_t"),
    ]


def sample_model(machine: int = 0x8664, **changes) -> PdbModel:
    pointer = 4 if machine in (0x14C, 0x1C4) else 8
    fields = dict(guid=GUID, age=3, machine=machine, sections=SECTIONS, functions=tuple(sample_functions()),
                  data=tuple(sample_data()), types=tuple(sample_types(pointer)), signature=0x5F000000,
                  module_name="sample.obj")
    fields.update(changes)
    return PdbModel(**fields)
