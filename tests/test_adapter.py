"""bn_adapter against the fake Binary Ninja API: identity, type conversion, collection and the PDB export."""

from __future__ import annotations

import os
import random
import stat
import sys

import binaryninja as bn
import pytest
from pe_builder import GUID, PDB_PATH, build_image, build_pe

from pdb_export import bn_adapter
from pdb_export.bn_adapter import (
    ExportCancelled,
    ExportOptions,
    NotExportable,
    TypeScope,
    analysis_running,
    bitfield_location,
    calling_convention_name,
    collect,
    convert_type,
    default_pdb_name,
    export_pdb,
    image_base,
    view_identity,
    view_image,
    write_file_atomic,
)
from pdb_export.core import codeview as cv
from pdb_export.core.errors import ExportError
from pdb_export.core.identity import CodeViewInfo, PeIdentity
from pdb_export.core.models import ExportLevel, Member, TypeInfo, TypeKind
from pdb_export.core.reader import read_pdb
from pdb_export.core.writer import WriteStats

T = bn.Type
K = TypeKind
BASE = 0x140000000


def pe_view(parent: bytes | None) -> bn.BinaryView:
    return bn.BinaryView(b"\x00" * 0x100, BASE, arch=bn.Architecture["x86_64"], parent_data=parent, view_type="PE")


def image_view(**kwargs) -> bn.BinaryView:
    image = build_image(**kwargs)
    return bn.BinaryView(bytes(0x5000), BASE, arch=bn.Architecture["x86_64"], parent_data=image, view_type="PE",
                         filename="/samples/app.exe")


@pytest.fixture
def view() -> bn.BinaryView:
    bv = image_view()
    arch = bv.arch
    point = T.structure([(T.int(4, alt_name="int"), "x"), (T.int(4, alt_name="int"), "y")])
    bv.define_user_type("point", point)
    node = T.structure_type("struct node", 16, [
        bn.StructureMember(T.pointer(arch, T.named_type_reference("node", 16, bn.NamedTypeReferenceClass.StructNamedTypeClass)),
                           "next", 0),
        bn.StructureMember(T.int(4, alt_name="int"), "value", 8)])
    bv.define_user_type("node", node)
    color = T.enumeration_type("color", 4, True, [bn.EnumerationMember("RED", 1), bn.EnumerationMember("BLUE")])
    bv.define_user_type("color", color)
    bv.define_user_type("DWORD", T.int(4, False, alt_name="unsigned long"))
    stdcall = bn.CallingConvention("stdcall")
    bv.add_function(BASE + 0x1000, "add", size=0x20, return_type=T.int(4, alt_name="int"),
                    params=[(T.int(4, alt_name="int"), "a"), (T.int(4, alt_name="int"), "b")],
                    calling_convention=stdcall)
    bv.add_function(BASE + 0x1020, "?greet@@YAPEBDPEBD@Z", full_name="char const* __cdecl greet(char const*)",
                    short_name="greet", size=0x30, return_type=T.pointer(arch, T.char()),
                    params=[(T.pointer(arch, T.char()), "")])
    bv.add_function(BASE + 0x1050, None, size=0x10, can_return=False)
    bv.add_function(BASE + 0x1060, "local_helper", size=8, binding=bn.SymbolBinding.LocalBinding)
    bv.add_function(BASE + 0x6000, "extern_puts", symbol_type=bn.SymbolType.ExternalSymbol)
    bv.add_function(BASE - 0x1000, "below_image", size=4)
    bv.define_user_data_var(BASE + 0x3000, T.int(4, alt_name="int"), "g_counter")
    bv.define_user_data_var(BASE + 0x3008, T.named_type_reference("point", 8, bn.NamedTypeReferenceClass.StructNamedTypeClass),
                            "g_origin")
    bv.define_user_data_var(BASE + 0x3010, T.named_type_reference("node", 16, bn.NamedTypeReferenceClass.StructNamedTypeClass),
                            "g_head")
    bv.define_user_data_var(BASE + 0x3020, T.named_type_reference("color", 4, bn.NamedTypeReferenceClass.EnumNamedTypeClass),
                            "g_color")
    bv.define_user_data_var(BASE + 0x3024, T.named_type_reference("DWORD", 4), "g_flags")
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE + 0x3030, "g_untyped"))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x2080, "CreateFileW"))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x2088, "__imp_CloseHandle"))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE, "__dos_header"))
    return bv


# -- identity ---------------------------------------------------------------------------------------------


def test_view_identity_reads_the_raw_parent_view():
    assert view_identity(pe_view(build_pe(age=7))) == PeIdentity(0x8664, True, CodeViewInfo(GUID, 7, PDB_PATH.decode()))
    assert view_identity(pe_view(build_pe(with_debug=False))) == PeIdentity(0x8664, True)


def test_view_identity_without_a_usable_parent():
    assert view_identity(pe_view(None)) is None
    assert view_identity(pe_view(b"\x7fELF" + bytes(100))) is None
    malformed = bytearray(build_pe())
    malformed[0x98:0x9A] = b"\x34\x12"  # unknown optional header magic: a ParseError, reported as no identity
    assert view_identity(pe_view(bytes(malformed))) is None
    assert view_identity(None) is None


def test_view_identity_tolerates_a_broken_view():
    class BrokenParent:
        @property
        def length(self):
            raise RuntimeError("closed")

        def read(self, offset, length):
            return build_pe()[offset:offset + length]

    class View:
        parent_view = BrokenParent()

    assert view_identity(View()).codeview.guid == GUID  # size unknown: reads are still bounded

    class NegativeParent(BrokenParent):
        length = -1

    View.parent_view = NegativeParent()
    assert view_identity(View()).codeview.age == 1


def test_view_image():
    image = view_image(image_view())
    assert image.image_base == BASE and [section.name for section in image.sections] == [".text", ".rdata", ".data",
                                                                                         ".bss"]
    assert view_image(pe_view(None)) is None and view_image(pe_view(b"MZ" + bytes(200))) is None
    truncated = build_image()[:0x1B0]
    assert view_image(pe_view(truncated)) is None


def test_default_pdb_name():
    assert default_pdb_name(image_view()) == "app.pdb"
    assert default_pdb_name(image_view(pdb_path=b"C:\\out\\we|ird?.pdb")) == "we_ird_.pdb"
    no_codeview = image_view(with_codeview=False)
    assert default_pdb_name(no_codeview) == "app.pdb"
    no_codeview.file.original_filename = "C:\\db\\target.dll.bndb"
    assert default_pdb_name(no_codeview) == "target.pdb"
    no_codeview.file.original_filename = ""
    no_codeview.file.filename = ""
    assert default_pdb_name(no_codeview) == "image.pdb"
    no_codeview.file.filename = "plain"
    assert default_pdb_name(no_codeview) == "plain.pdb"


def test_small_helpers():
    assert bitfield_location(1, 0, 4) == (0, 8) and bitfield_location(0, 3, 4) == (0, 3)
    assert bitfield_location(5, 2, 4) == (4, 10) and bitfield_location(3, 0, 0) == (3, 0)
    assert calling_convention_name(bn.CallingConvention("stdcall")) == "stdcall"
    assert calling_convention_name(bn.CallingConvention("__fastcall")) == "fastcall"
    assert calling_convention_name(bn.CallingConvention("win64")) is None
    assert calling_convention_name(None) is None and calling_convention_name(bn.CallingConvention()) is None
    view = image_view()
    assert image_base(view) == BASE

    class NoBase:
        @property
        def image_base(self):
            raise RuntimeError("no")

        start = 0x400000

    assert image_base(NoBase()) == 0x400000 and image_base(object()) == 0
    view.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState)
    assert analysis_running(view)
    view.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.HoldState)
    assert not analysis_running(view) and not analysis_running(None)


# -- types ------------------------------------------------------------------------------------------------


def convert(bn_type, bv=None, pointer_size=8):
    return convert_type(bv or image_view(), bn_type, pointer_size)


def test_convert_basic_types():
    cases = [(T.int(4, alt_name="int"), ("int", K.SIGNED, 4)), (T.int(4, False), ("uint32_t", K.UNSIGNED, 4)),
             (T.char(), ("char", K.CHAR, 1)), (T.int(1, True, "int8_t"), ("int8_t", K.SIGNED, 1)),
             (T.bool(), ("bool", K.BOOL, 1)), (T.float(8), ("double", K.FLOAT, 8)),
             (T.wide_char(2, "wchar_t"), ("wchar_t", K.WCHAR, 2))]
    for bn_type, (key, kind, size) in cases:
        result, registry = convert(bn_type)
        assert result == key and registry[key].kind is kind and registry[key].size == size
    assert convert(T.void()) == (None, {})
    assert convert(T.int(32))[0] is None  # no 32-byte integer


def test_convert_derived_types():
    arch = bn.Architecture["x86_64"]
    key, registry = convert(T.pointer(arch, T.int(4, alt_name="int")))
    assert key == "int*" and registry["int*"].target == "int" and registry["int*"].size == 8
    key, registry = convert(T.pointer(arch, T.void(), 4))
    assert key == "void* __ptr32" and registry[key].size == 4 and registry[key].target is None
    constant = T.char().mutable_copy()
    constant.const = True
    key, registry = convert(T.pointer(arch, constant.immutable_copy()))
    assert key == "char const*" and registry["char const"].kind is K.MODIFIER and registry["char const"].const
    cv_void = T.void().mutable_copy()
    cv_void.const = cv_void.volatile = True
    key, registry = convert(cv_void.immutable_copy())
    assert key == "void const volatile" and registry["void"].kind is K.VOID
    key, registry = convert(T.array(T.int(2, alt_name="short"), 3))
    assert key == "short[3]" and registry[key].count == 3 and registry[key].size == 6
    function = T.function(T.int(4, alt_name="int"), [(T.char(), "c")], bn.CallingConvention("fastcall"),
                          variable_arguments=True)
    key, registry = convert(function)
    assert key == "int(char, ...) __fastcall" and registry[key].variadic
    assert registry[key].calling_convention == "fastcall" and registry[key].params == ("char",)
    # A parameter or return type that cannot be described keeps its place as raw bytes of its size (counted).
    converter = bn_adapter._TypeConverter(image_view(), 8)
    assert converter.convert(T.function(T.int(4), [(T.int(32), "bad")])) == "int32_t(unsigned char[32])"
    assert converter.placeholders == 1 and converter.lost == 0
    assert convert(T.function(T.int(32)))[0] == "unsigned char[32]()"
    assert convert(T.array(T.int(32), 2))[0] is None
    assert convert(bn.Type(bn.TypeClass.VarArgsTypeClass, 0, "..."))[0] is None
    assert convert(None)[0] is None


def test_convert_aggregates(view):
    key, registry = convert(view.get_type_by_name("point"), view)
    assert key == "struct point" and registry[key].members == (Member("x", 0, "int"), Member("y", 4, "int"))
    key, registry = convert(view.get_type_by_name("node"), view)
    assert registry[key].members[0] == Member("next", 0, "struct node*")
    assert registry["struct node*"].target == "struct node"
    anonymous = T.structure([(T.int(4, alt_name="int"), "a")])
    first, registry = convert(T.array(anonymous, 2))
    assert registry["struct <unnamed-tag> #1"].anonymous and registry["struct <unnamed-tag> #1"].name == "<unnamed-tag>"
    union = T.structure([(T.int(4, alt_name="int"), "i"), (T.float(4), "f")], type=bn.StructureVariant.UnionStructureType)
    key, registry = convert(union)
    assert registry[key].kind is K.UNION and registry[key].size == 4
    bits = T.structure([bn.StructureMember(T.int(4, False, "unsigned int"), "a", 0, bit_position=0, bit_width=3),
                        bn.StructureMember(T.int(4, False, "unsigned int"), "c", 1, bit_position=0, bit_width=1),
                        bn.StructureMember(T.int(4, alt_name="int"), "", 4),
                        bn.StructureMember(T.int(32), "broken", 8)], packed=True)
    key, registry = convert(bits)
    members = registry[key].members
    assert members[0] == Member("a", 0, "unsigned int", 3, 0) and members[1] == Member("c", 0, "unsigned int", 1, 8)
    assert members[2].name == "field_4" and registry[key].packed
    assert members[3] == Member("broken", 8, "unsigned char[32]") and len(members) == 4  # kept as its raw bytes
    base = T.structure_type("class derived", 12, [bn.StructureMember(T.int(4, alt_name="int"), "extra", 8)])
    base._bases = [bn.BaseStructure(T.named_type_reference("point", 8, bn.NamedTypeReferenceClass.StructNamedTypeClass), 0)]
    key, registry = convert(base, view)
    assert key == "class derived" and registry[key].members[0] == Member(None, 0, "struct point", base_class=True)


def test_convert_enumerations_and_references(view):
    key, registry = convert(view.get_type_by_name("color"), view)
    assert key == "enum color" and [(item.name, item.value) for item in registry[key].enumerators] == [
        ("RED", 1), ("BLUE", 2)]
    assert registry[key].target == "int32_t"
    anonymous = T.enumeration(members=[("A", 5)], width=1)
    key, registry = convert(anonymous)
    assert registry[key].anonymous and registry[key].size == 1 and registry[key].target == "uint8_t"
    key, registry = convert(T.named_type_reference("DWORD", 4), view)
    assert key == "DWORD" and registry[key].kind is K.TYPEDEF and registry[key].target == "unsigned long"
    key, registry = convert(T.named_type_reference("missing", 0, bn.NamedTypeReferenceClass.StructNamedTypeClass), view)
    assert key == "struct missing" and registry[key].declaration
    key, registry = convert(T.named_type_reference("missing_e", 2, bn.NamedTypeReferenceClass.EnumNamedTypeClass), view)
    assert registry[key].declaration and registry[key].size == 2
    view.define_user_type("loop", T.named_type_reference("loop", 4))
    assert convert(T.named_type_reference("loop", 4), view)[0] is None
    view.define_user_type("void_t", T.void())
    key, registry = convert(T.named_type_reference("void_t", 0), view)
    assert key == "void_t" and registry[key].target == "void"
    assert convert(T.named_type_reference("nowhere", 4), view)[0] is None


def test_conversion_limits(monkeypatch, view):
    arch = view.arch
    deep = T.int(4, alt_name="int")
    for _ in range(80):
        deep = T.pointer(arch, deep)
    converter = bn_adapter._TypeConverter(view, 8)
    assert isinstance(converter.convert(deep), str) and converter.cuts == 1  # the innermost levels are cut (void)
    monkeypatch.setattr(bn_adapter, "_MAX_TYPE_STEPS", 3)
    converter = bn_adapter._TypeConverter(view, 8)
    converter.convert(T.function(T.int(4), [(T.int(4), "a"), (T.int(2), "b"), (T.int(1), "c")]))
    assert converter.cuts == 1
    monkeypatch.setattr(bn_adapter, "MAX_TYPES", 1)
    converter = bn_adapter._TypeConverter(view, 8)
    assert converter.convert(T.pointer(arch, T.int(4))) is None and converter.refused == 1


# -- collection -------------------------------------------------------------------------------------------


def test_collect(view):
    progress = []
    collection = collect(view, progress=progress.append)
    model = collection.model
    assert model.guid == GUID and model.age == 1 and model.machine == 0x8664 and model.signature == 0x5F000000
    assert [section.name for section in model.sections] == [".text", ".rdata", ".data", ".bss"]
    assert model.sections[3].virtual_size == 0x200 and model.module_name == "app.obj"
    functions = {function.name: function for function in model.functions}
    assert set(functions) == {"add", "greet", "sub_140001050", "local_helper"}
    assert functions["add"].rva == 0x1000 and functions["add"].size == 0x20 and functions["add"].param_names == ("a", "b")
    assert model.type(functions["add"].type_key).calling_convention == "stdcall"
    assert functions["greet"].public_name == "?greet@@YAPEBDPEBD@Z" and functions["greet"].param_names == ("arg1",)
    assert functions["sub_140001050"].noreturn and functions["local_helper"].local
    data = {symbol.name: symbol for symbol in model.data}
    assert data["g_counter"].type_key == "int" and data["g_origin"].type_key == "struct point"
    assert data["g_flags"].type_key == "DWORD" and data["g_untyped"].type_key is None
    assert data["__imp_CreateFileW"].rva == 0x2080 and "__imp_CloseHandle" in data
    assert data["__dos_header"].rva == 0
    assert collection.skipped == 1 and "below_image" in collection.skipped_details[0]
    assert model.type("struct node").members[0].type_key == "struct node*"
    assert model.type("enum color") is not None and model.type("DWORD").kind is K.TYPEDEF
    assert collection.type_scope == TypeScope("user", 4, 4, 0, 0)  # point, node, color and DWORD are user types
    assert progress and progress[-1] == "building the PDB model"
    assert not collection.analysis_running


def test_collect_options(view):
    publics = collect(view, ExportOptions(ExportLevel.PUBLICS))
    assert all(function.type_key is None for function in publics.model.functions) and publics.model.types == ()
    assert publics.type_scope is None  # only the types level describes the view's named types
    prototypes = collect(view, ExportOptions(ExportLevel.PROTOTYPES, include_data=False))
    assert prototypes.model.data == () and prototypes.model.type("DWORD") is None and prototypes.type_scope is None
    assert prototypes.model.type(next(f.type_key for f in prototypes.model.functions if f.name == "add")) is not None
    assert ExportOptions().all_types is False
    with pytest.raises(ExportError, match="unknown export level"):
        ExportOptions("types")  # type: ignore[arg-type]
    with pytest.raises(ExportError, match="include_data"):
        ExportOptions(include_data=1)  # type: ignore[arg-type]
    with pytest.raises(ExportError, match="all_types"):
        ExportOptions(all_types="yes")  # type: ignore[arg-type]


def test_collect_refuses_views_without_a_matchable_identity():
    with pytest.raises(NotExportable, match="not a PE image") as info:
        collect(pe_view(None))
    assert "not a PE image" in info.value.explanation
    with pytest.raises(NotExportable, match="no CodeView"):
        collect(image_view(with_codeview=False))


def test_collect_can_be_cancelled(view):
    def stop(message):
        raise ExportCancelled("cancelled")

    with pytest.raises(ExportCancelled):
        collect(view, progress=stop)


def test_collect_skips_unusable_entries(monkeypatch):
    bv = image_view()
    bv.add_function(BASE + 0x1000, "ok", size=4)
    broken = bv.add_function(BASE + 0x1010, "x", size=4)
    broken._start = None
    bv.add_function(BASE + 0x1020, "\x00", size=4)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE + 0x3000, "  "))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, BASE - 8, "under"))
    collection = collect(bv)
    assert [function.name for function in collection.model.functions] == ["ok"]
    assert collection.skipped == 4
    monkeypatch.setattr(bn_adapter, "MAX_SYMBOLS", 0)
    with pytest.raises(ExportError, match="more than 0 functions"):
        collect(bv)


def test_collect_counts_type_cuts(monkeypatch, view):
    monkeypatch.setattr(bn_adapter, "MAX_TYPES", 3)
    collection = collect(view)
    assert dict(collection.incomplete)["type_table_full"] >= 1
    monkeypatch.setattr(bn_adapter, "MAX_TYPES", 100000)
    monkeypatch.setattr(bn_adapter, "_MAX_TYPE_STEPS", 1)
    assert dict(collect(view).incomplete)["type_cut"] >= 1


# -- nothing is dropped silently -----------------------------------------------------------------------------

STRUCT_REF = bn.NamedTypeReferenceClass.StructNamedTypeClass
INT = T.int(4, alt_name="int")


def chain_view(count: int) -> bn.BinaryView:
    """``S0 { S1* next; int v; } -> S1 { S2* next; int v; } -> ...``, linked by named references."""
    bv = image_view()
    for index in range(count):
        members = [bn.StructureMember(INT, "v", 8)]
        if index + 1 < count:
            target = T.named_type_reference(f"S{index + 1}", 16, STRUCT_REF)
            members.insert(0, bn.StructureMember(T.pointer(bv.arch, target), "next", 0))
        bv.define_user_type(f"S{index}", T.structure_type(f"struct S{index}", 16, members))
    bv.define_user_data_var(BASE + 0x3000, T.named_type_reference("S0", 16, STRUCT_REF), "g_head")
    return bv


@pytest.mark.parametrize("level", [ExportLevel.TYPES, ExportLevel.PROTOTYPES])
def test_pointer_chains_of_named_structures_keep_every_member(level):
    count = 200  # far past the depth budget (64) a definition-at-the-pointer conversion would use up
    collection = collect(chain_view(count), ExportOptions(level))
    model = collection.model
    for index in range(count):
        info = model.type(f"struct S{index}")
        expected = [("next", 0, f"struct S{index + 1}*"), ("v", 8, "int")] if index + 1 < count else [("v", 8, "int")]
        assert [(member.name, member.offset, member.type_key) for member in info.members] == expected, index
        assert not info.declaration and info.size == 16
    assert collection.incomplete == () and collection.skipped == 0


def test_pointer_chains_round_trip_through_the_pdb(tmp_path):
    export_pdb(chain_view(100), str(tmp_path / "app.pdb"))
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    for index in (0, 32, 65, 98):
        assert [member[0] for member in pdb.layout(f"S{index}")["members"]] == ["next", "v"]
    assert [member[0] for member in pdb.layout("S99")["members"]] == ["v"]


def test_deep_chains_of_structures_nested_by_value_round_trip_whole(tmp_path):
    count = 80  # deeper than both the converter's and the writer's depth limits (64)
    bv = image_view()
    for index in range(count):
        members = [bn.StructureMember(INT, "v", 0)]
        if index + 1 < count:
            inner = T.named_type_reference(f"B{index + 1}", 4 * (count - index - 1), STRUCT_REF)
            members.append(bn.StructureMember(inner, "inner", 4))
        bv.define_user_type(f"B{index}", T.structure_type(f"struct B{index}", 4 * (count - index), members))
    bv.define_user_data_var(BASE + 0x3000, T.named_type_reference("B0", 4 * count, STRUCT_REF), "g_head")
    report = export_pdb(bv, str(tmp_path / "app.pdb"))
    assert report.incomplete == () and report.skipped == 0
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    for index in range(count - 1):
        layout = pdb.layout(f"B{index}")
        assert layout["size"] == 4 * (count - index), index
        assert layout["members"] == [("v", 0, "int", None, None), ("inner", 4, f"struct B{index + 1}", None, None)]
    assert pdb.layout(f"B{count - 1}")["members"] == [("v", 0, "int", None, None)]
    assert {item["name"]: item["type"] for item in pdb.data()}["g_head"] == "struct B0"


def test_a_struct_reached_through_a_pointer_by_value_is_defined_later():
    bv = image_view()
    inner = T.structure_type("struct inner", 4, [bn.StructureMember(INT, "x", 0)])
    key, registry = convert(T.pointer(bv.arch, inner), bv)
    assert key == "struct inner*" and registry["struct inner"].members == (Member("x", 0, "int"),)


def test_missing_typedefs_keep_the_prototype_and_member_as_bytes():
    bv = image_view()
    handle = T.named_type_reference("HANDLE", 8)  # never defined in the view (a deleted or unimported type)
    bv.add_function(BASE + 0x1000, "CloseIt", size=0x10, return_type=INT, params=[(handle, "h"), (INT, "flags")])
    bv.define_user_type("ctx", T.structure([(handle, "h"), (INT, "n")]))
    bv.define_user_data_var(BASE + 0x3000, handle, "g_handle")
    collection = collect(bv)
    model = collection.model
    close = model.functions[0]
    prototype = model.type(close.type_key)
    assert prototype.target == "int" and prototype.params == ("unsigned char[8]", "int")
    assert close.param_names == ("h", "flags")
    assert model.data[0].type_key == "unsigned char[8]"
    assert [(member.name, member.offset, member.type_key) for member in model.type("struct ctx").members] == [
        ("h", 0, "unsigned char[8]"), ("n", 8, "int")]
    assert dict(collection.incomplete)["type_bytes"] == 3


def test_typedef_cycles_and_sizeless_references_are_counted():
    bv = image_view()
    bv.define_user_type("A", T.named_type_reference("B", 4))
    bv.define_user_type("B", T.named_type_reference("A", 4))
    bv.define_user_data_var(BASE + 0x3000, T.named_type_reference("A", 4), "g_cycle")
    bv.define_user_data_var(BASE + 0x3008, T.named_type_reference("nowhere", 0), "g_sizeless")
    bv.define_user_type("holder", T.structure([(T.named_type_reference("nowhere", 0), "lost"), (INT, "kept")]))
    collection = collect(bv)
    data = {symbol.name: symbol for symbol in collection.model.data}
    assert data["g_cycle"].type_key == "unsigned char[4]" and data["g_sizeless"].type_key is None
    assert [member.name for member in collection.model.type("struct holder").members] == ["kept"]
    incomplete = dict(collection.incomplete)
    assert incomplete["type_bytes"] == 1
    assert incomplete["type_lost"] == 4  # g_sizeless, the member, and the typedefs A and B themselves
    report = bn_adapter.ExportReport("x.pdb", "x.pdb", "{}", 1, ExportLevel.TYPES, WriteStats(),
                                     incomplete=collection.incomplete)
    lines = report.incomplete_lines()
    assert any("raw bytes" in line and "at least 1" in line for line in lines)
    assert any("no known size" in line and "at least 4" in line for line in lines)


def test_undescribable_parts_are_counted():
    bv = image_view()
    huge = T.array(T.int(32), 1)  # no 32-byte integer
    bv.define_user_type("holder", T.structure([(INT, "a"), (huge, "huge"), (INT, "b")]))
    bv.add_function(BASE + 0x1000, "f", size=4, return_type=INT, params=[(T.int(32), "x")])
    bv.add_function(BASE + 0x1010, "many", size=4, return_type=INT,
                    params=[(INT, f"p{index}") for index in range(bn_adapter.MAX_PARAMETERS + 1)])
    collection = collect(bv)
    model = collection.model
    assert [(member.name, member.offset, member.type_key) for member in model.type("struct holder").members] == [
        ("a", 0, "int"), ("huge", 4, "unsigned char[32]"), ("b", 36, "int")]
    functions = {function.name: function for function in model.functions}
    assert model.type(functions["f"].type_key).params == ("unsigned char[32]",)
    assert functions["many"].type_key is None and functions["many"].param_names == ()
    incomplete = dict(collection.incomplete)
    assert incomplete["type_bytes"] == 2 and incomplete["type_lost"] == 1


def test_long_derived_keys_are_shortened_not_dropped():
    bv = image_view()
    long_name = "std::basic_string<" + "x" * 9000 + ">"
    bv.define_user_type(long_name, T.structure_type(f"struct {long_name}", 8, [bn.StructureMember(INT, "m", 0)]))
    pointer = T.pointer(bv.arch, T.named_type_reference(long_name, 8, STRUCT_REF))
    bv.add_function(BASE + 0x1000, "g", size=4, return_type=pointer, params=[(pointer, "a"), (pointer, "b")])
    collection = collect(bv)
    model = collection.model
    prototype = model.type(model.functions[0].type_key)
    assert len(prototype.key.encode()) <= bn_adapter.MAX_NAME_BYTES and "...#" in prototype.key
    assert prototype.params == (f"struct {long_name}*",) * 2 and prototype.target == f"struct {long_name}*"
    assert collection.incomplete == ()
    assert bn_adapter._bounded_key("short") == "short"


def test_names_sharing_a_long_prefix_stay_different_types():
    bv = image_view()
    prefix = "std::map<" + "x" * 5000
    for suffix, size, member in ((",A>", 4, "only_in_a"), (",B>", 8, "only_in_b")):
        name = prefix + suffix
        bv.define_user_type(name, T.structure_type(f"struct {name}", size, [bn.StructureMember(INT, member, 0)]))
    bv.define_user_data_var(BASE + 0x3000, T.named_type_reference(prefix + ",A>", 4, STRUCT_REF), "g_a")
    bv.define_user_data_var(BASE + 0x3008, T.named_type_reference(prefix + ",B>", 8, STRUCT_REF), "g_b")
    collection = collect(bv)
    model = collection.model
    a, b = (model.type(f"struct {prefix}{suffix}") for suffix in (",A>", ",B>"))
    assert (a.size, a.members[0].name) == (4, "only_in_a") and (b.size, b.members[0].name) == (8, "only_in_b")
    assert [symbol.type_key for symbol in model.data] == [a.key, b.key]
    assert collection.incomplete == ()


def test_names_too_long_for_a_key_are_counted():
    bv = image_view()
    name = "n" * (bn_adapter.MAX_NAME_BYTES + 1)
    bv.define_user_type(name, T.structure_type(f"struct {name}", 8, [bn.StructureMember(INT, "m", 0)]))
    reference = T.named_type_reference(name, 8, STRUCT_REF)
    bv.define_user_data_var(BASE + 0x3000, reference, "g_value")
    bv.define_user_data_var(BASE + 0x3008, T.pointer(bv.arch, reference), "g_pointer")
    collection = collect(bv)
    data = {symbol.name: symbol for symbol in collection.model.data}
    assert data["g_value"].type_key == "unsigned char[8]" and data["g_pointer"].type_key == "unsigned char[8]*"
    incomplete = dict(collection.incomplete)
    assert incomplete["type_bytes"] == 2 and incomplete["type_lost"] == 1  # the definition itself
    long_function = "f" * (bn_adapter.MAX_NAME_BYTES + 10)
    bv.add_function(BASE + 0x1000, long_function, size=4)
    names = [function.name for function in collect(bv).model.functions]
    assert names == ["f" * bn_adapter.MAX_NAME_BYTES]  # a symbol name is cut (the writer counts the cut)
    assert bn_adapter._label("\u00e9" * bn_adapter.MAX_NAME_BYTES) == "\u00e9" * (bn_adapter.MAX_NAME_BYTES // 2)
    assert bn_adapter._label(" ") is None


def test_one_key_never_names_two_different_types():
    converter = bn_adapter._TypeConverter(image_view(), 8)
    assert converter.make("int", K.SIGNED, 4, "int") == "int"
    assert converter.make("int", K.SIGNED, 4, "int") == "int"  # the same type again
    assert converter.make("int", K.SIGNED, 8, "int") is bn_adapter._FAIL
    assert converter.registry["int"].size == 4


def test_a_typedef_and_the_basic_type_it_names_share_their_key():
    fail = bn_adapter._FAIL
    converter = bn_adapter._TypeConverter(image_view(), 8)
    make, registry = converter.make, converter.registry
    make("int", K.SIGNED, 4, "int")
    # The typedef first: the basic type Binary Ninja spells like it is the same type, the typedef is kept.
    assert make("int32_t", K.TYPEDEF, name="int32_t", target="int") == "int32_t"
    assert make("int32_t", K.SIGNED, 4, "int32_t") == "int32_t" and registry["int32_t"].kind is K.TYPEDEF
    assert make("int32_t", K.UNSIGNED, 4, "int32_t") is fail  # other signedness
    assert make("int32_t", K.SIGNED, 8, "int32_t") is fail  # other size
    assert make("int32_t", K.FLOAT, 4, "int32_t") is fail  # not an integer
    assert make("int32_t", K.TYPEDEF, name="int32_t", target="long") is fail  # a second, different typedef
    # The basic type first: a typedef naming it (here through another typedef) replaces it under the key.
    make("unsigned char", K.UNSIGNED, 1, "unsigned char")
    make("BYTE", K.TYPEDEF, name="BYTE", target="unsigned char")
    assert make("uint8_t", K.UNSIGNED, 1, "uint8_t") == "uint8_t"
    assert make("uint8_t", K.TYPEDEF, name="uint8_t", target="BYTE") == "uint8_t"
    assert registry["uint8_t"] == TypeInfo("uint8_t", K.TYPEDEF, name="uint8_t", target="BYTE")
    # Booleans and wide characters are unsigned integers of their size; char is signed.
    make("unsigned short", K.UNSIGNED, 2, "unsigned short")
    assert make("wchar_t", K.WCHAR, 2, "wchar_t") == "wchar_t"
    assert make("wchar_t", K.TYPEDEF, name="wchar_t", target="unsigned short") == "wchar_t"
    make("char", K.CHAR, 1, "char")
    assert make("int8_t", K.TYPEDEF, name="int8_t", target="char") == "int8_t"
    assert make("int8_t", K.SIGNED, 1, "int8_t") == "int8_t" and make("int8_t", K.UNSIGNED, 1, "int8_t") is fail
    make("float", K.FLOAT, 4, "float")
    assert make("float32", K.TYPEDEF, name="float32", target="float") == "float32"
    assert make("float32", K.FLOAT, 4, "float32") == "float32" and make("float32", K.FLOAT, 8, "float32") is fail
    make("void", K.VOID, 0, "void")
    assert make("VOID", K.TYPEDEF, name="VOID", target="void") == "VOID" and make("VOID", K.VOID, 0, "VOID") == "VOID"
    # A typedef of anything else never takes the key of a basic type, nor a basic type the key of such a typedef.
    make("struct s", K.STRUCT, 4, "s", members=(Member("m", 0, "int"),))
    assert make("bool", K.BOOL, 1, "bool") == "bool"
    assert make("bool", K.TYPEDEF, name="bool", target="struct s") is fail and registry["bool"].kind is K.BOOL
    assert make("s_t", K.TYPEDEF, name="s_t", target="struct s") == "s_t" and make("s_t", K.SIGNED, 4, "s_t") is fail
    assert make("struct s", K.SIGNED, 4, "struct s") is fail
    # A typedef that names the basic type under its own key through another typedef: the basic type stays.
    make("myint", K.SIGNED, 4, "myint")
    make("alias", K.TYPEDEF, name="alias", target="myint")
    assert make("myint", K.TYPEDEF, name="myint", target="alias") == "myint" and registry["myint"].kind is K.SIGNED
    # A typedef chain too long to follow, or one that ends in no type, names no basic type.
    make("t0", K.TYPEDEF, name="t0", target="int")
    for index in range(1, 70):
        make(f"t{index}", K.TYPEDEF, name=f"t{index}", target=f"t{index - 1}")
    assert make("t69", K.SIGNED, 4, "t69") is fail and make("t3", K.SIGNED, 4, "t3") == "t3"
    make("dangling", K.TYPEDEF, name="dangling", target="nothing")
    assert make("dangling", K.SIGNED, 4, "dangling") is fail
    assert converter.refused == 0


def stdint_view(typedef_first: bool) -> bn.BinaryView:
    """Typedefs ``int32_t``, ``uint32_t`` and ``int64_t`` and the basic types Binary Ninja spells alike.

    ``typedef_first`` chooses which of a typedef and its basic type the
    export converts first: Binary Ninja prints ``T.int(4)`` as ``int32_t``
    and an unsigned 4-byte enumeration's integer type as ``uint32_t``.
    """
    bv = image_view()
    bv.define_user_type("int32_t", INT)  # typedef int int32_t
    bv.define_user_type("uint32_t", T.int(4, False, "unsigned int"))
    bv.define_user_type("int64_t", T.int(8, alt_name="long long"))  # only reached through the view's type list
    typedef, basic = T.named_type_reference("int32_t", 4), T.int(4)
    first, second = (typedef, basic) if typedef_first else (basic, typedef)
    bv.add_function(BASE + 0x1000, "first", size=0x10, return_type=INT, params=[(first, "a")])
    bv.add_function(BASE + 0x1010, "second", size=0x10, return_type=INT, params=[(second, "b")])
    bv.add_function(BASE + 0x1020, "wide", size=0x10, return_type=T.int(8), params=[(T.int(8), "c")])
    bv.define_user_type("pair", T.structure([(first, "x"), (second, "y")]))
    flags = T.enumeration_type("flags", 4, False, [bn.EnumerationMember("ON", 1)])
    bv.define_user_type("flags", flags)
    count = (BASE + 0x3008, T.named_type_reference("uint32_t", 4), "g_count")
    if typedef_first:
        bv.define_user_data_var(*count)
    bv.define_user_data_var(BASE + 0x3000, flags, "g_flags")
    if not typedef_first:
        bv.define_user_data_var(*count)
    return bv


@pytest.mark.parametrize("typedef_first", [True, False])
def test_stdint_typedefs_and_the_basic_types_spelled_alike_are_one_type(tmp_path, typedef_first):
    bv = stdint_view(typedef_first)
    collection = collect(bv)
    model = collection.model
    assert [(function.name, function.type_key) for function in model.functions] == [
        ("first", "int(int32_t)"), ("second", "int(int32_t)"), ("wide", "int64_t(int64_t)")]
    assert model.type("int32_t") == TypeInfo("int32_t", K.TYPEDEF, name="int32_t", target="int")
    assert model.type("uint32_t") == TypeInfo("uint32_t", K.TYPEDEF, name="uint32_t", target="unsigned int")
    assert model.type("int64_t") == TypeInfo("int64_t", K.TYPEDEF, name="int64_t", target="long long")
    assert model.type("enum flags").target == "uint32_t"
    assert [(member.name, member.type_key) for member in model.type("struct pair").members] == [
        ("x", "int32_t"), ("y", "int32_t")]
    assert {symbol.name: symbol.type_key for symbol in model.data}["g_count"] == "uint32_t"
    assert collection.incomplete == () and collection.skipped == 0
    export_pdb(bv, str(tmp_path / "app.pdb"))
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    functions = {item["name"]: item for item in pdb.functions()}
    assert functions["first"]["type"] == functions["second"]["type"] == "int (int)"
    assert functions["first"]["params"] == [("a", "int")] and functions["second"]["params"] == [("b", "int")]
    assert functions["wide"]["type"] == "__int64 (__int64)"
    assert pdb.layout("pair")["members"] == [("x", 0, "int", None, None), ("y", 4, "int", None, None)]
    assert pdb.layout("flags")["underlying"] == "unsigned int"  # the typedef's signedness, not a guess
    typedefs = pdb.typedefs()
    assert (typedefs["int32_t"], typedefs["uint32_t"], typedefs["int64_t"]) == (cv.T_INT4, cv.T_UINT4, cv.T_QUAD)
    assert {item["name"]: item["type"] for item in pdb.data()}["g_count"] == "unsigned int"


@pytest.mark.parametrize("typedef_first", [True, False])
def test_a_typedef_of_another_type_spelled_like_a_basic_type_is_not_merged(typedef_first):
    bv = image_view()
    bv.define_user_type("int32_t", T.int(2, alt_name="short"))  # an odd header: not a 4-byte integer
    typedef, basic = T.named_type_reference("int32_t", 2), T.int(4)
    first, second = (typedef, basic) if typedef_first else (basic, typedef)
    bv.add_function(BASE + 0x1000, "first", size=0x10, return_type=INT, params=[(first, "a")])
    bv.add_function(BASE + 0x1010, "second", size=0x10, return_type=INT, params=[(second, "b")])
    collection = collect(bv)
    model = collection.model
    params = [model.type(function.type_key).params[0] for function in model.functions]
    # The type converted first keeps the key; the other keeps its size as raw bytes (counted), never the wrong type.
    assert params == ["int32_t", "unsigned char[2]" if not typedef_first else "unsigned char[4]"]
    assert model.type("int32_t").kind is (K.TYPEDEF if typedef_first else K.SIGNED)
    incomplete = dict(collection.incomplete)
    assert incomplete["type_bytes"] == 1
    assert incomplete.get("type_lost", 0) == (0 if typedef_first else 1)  # the typedef itself had no key left


@pytest.mark.parametrize("reference_first", [True, False])
def test_an_undefined_typedef_spelled_like_a_basic_type_stays_raw_bytes(reference_first):
    bv = image_view()
    undefined, basic = T.named_type_reference("uint16_t", 2), T.int(2, False)  # "uint16_t" is not in the view
    first, second = (undefined, basic) if reference_first else (basic, undefined)
    bv.add_function(BASE + 0x1000, "first", size=0x10, return_type=INT, params=[(first, "a")])
    bv.add_function(BASE + 0x1010, "second", size=0x10, return_type=INT, params=[(second, "b")])
    collection = collect(bv)
    params = {function.name: collection.model.type(function.type_key).params[0]
              for function in collection.model.functions}
    assert params == ({"first": "unsigned char[2]", "second": "uint16_t"} if reference_first else
                      {"first": "uint16_t", "second": "unsigned char[2]"})
    assert collection.model.type("uint16_t").kind is K.UNSIGNED and dict(collection.incomplete) == {"type_bytes": 1}


def test_definitions_that_cannot_be_registered_become_counted_declarations(monkeypatch):
    bv = chain_view(3)
    monkeypatch.setattr(bn_adapter, "MAX_TYPES", 5)
    converter = bn_adapter._TypeConverter(bv, 8)
    key = converter.convert(T.named_type_reference("S0", 16, STRUCT_REF), fallback=True)
    assert key == "struct S0" and converter.refused and converter.lost
    assert not converter.pending and "struct S2" in converter.attempted
    lost = converter.lost
    # A later reference to a definition that could not be registered at all is not queued again.
    if "struct S2" not in converter.registry:
        assert converter.defer("struct S2", None) is bn_adapter._FAIL
    assert converter.defer("struct " + "n" * bn_adapter.MAX_NAME_BYTES, None) is bn_adapter._FAIL
    assert converter.lost == lost


def test_bitfields_that_straddle_their_aligned_unit():
    assert bitfield_location(3, 0, 4, 20) == (3, 0)  # packed: the unit starts at the field's first byte
    assert bitfield_location(1, 0, 4, 20) == (0, 8)  # fits in the aligned unit, as MSVC lays it out
    assert bitfield_location(1, 4, 1, 8) is None  # eight bits from bit 4 fit no byte-sized unit
    bv = image_view()
    uint32 = T.int(4, False, "uint32_t")
    packed = T.structure([bn.StructureMember(T.array(T.char(), 3), "a", 0),
                          bn.StructureMember(uint32, "x", 3, bit_position=0, bit_width=20),
                          bn.StructureMember(T.int(1, False, "uint8_t"), "y", 5, bit_position=4, bit_width=8),
                          bn.StructureMember(T.int(32), "z", 7, bit_position=0, bit_width=3)], packed=True)
    converter = bn_adapter._TypeConverter(bv, 8)
    key = converter.convert(packed)
    members = converter.registry[key].members
    assert members[1] == Member("x", 3, "uint32_t", 20, 0)
    assert members[2] == Member("y", 5, "unsigned char[2]")  # bits 44 to 51: the two bytes that hold them
    assert members[3] == Member("z", 7, "unsigned char[1]")  # its type cannot be described
    assert converter.placeholders == 2 and converter.lost == 0


def test_a_named_void_type_becomes_a_typedef_of_void(tmp_path):
    """Binary Ninja keeps types it cannot describe (and Windows' MENUTEMPLATEW) as names for void."""
    bv = image_view()
    bv.define_user_type("MENUTEMPLATEW", T.void())
    bv.define_user_type("std::_Tree_val<int>", T.void())  # a C++ template class Binary Ninja imported as void
    const_void = T.void().mutable_copy()
    const_void.const = True
    bv.define_user_type("CONST_VOID_T", const_void.immutable_copy())
    collection = collect(bv)
    model = collection.model
    assert model.type("MENUTEMPLATEW") == TypeInfo("MENUTEMPLATEW", K.TYPEDEF, name="MENUTEMPLATEW", target="void")
    assert model.type("std::_Tree_val<int>").target == "void" and model.type("CONST_VOID_T").target == "void const"
    assert collection.incomplete == ()  # described, so no longer counted as lost
    export_pdb(bv, str(tmp_path / "app.pdb"))
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    typedefs = pdb.typedefs()
    assert typedefs["MENUTEMPLATEW"] == typedefs["std::_Tree_val<int>"] == cv.T_VOID  # S_UDT of T_VOID (0x0003)
    assert pdb.type_text(typedefs["CONST_VOID_T"]) == "void const"
    # A name for void is still counted as lost when nothing can be registered for it (here "void" names another type).
    converter = bn_adapter._TypeConverter(bv, 8)
    converter.registry = {"void": TypeInfo("void", K.UNSIGNED, 1, "void")}
    assert converter.named_type("MENUTEMPLATEW", T.void()) is bn_adapter._FAIL and converter.lost == 1


# -- the types scope: user types and every type the exported symbols refer to ----------------------------------

UNION_REF = bn.NamedTypeReferenceClass.UnionNamedTypeClass
ENUM_REF = bn.NamedTypeReferenceClass.EnumNamedTypeClass
TAG_REFS = {"struct": STRUCT_REF, "union": UNION_REF, "enum": ENUM_REF}


def laid_out(name, members, union=False):
    """A registered structure (or union) ``name`` with ``(type, name)`` members laid out one after another."""
    items, offset = [], 0
    for member_type, member_name in members:
        items.append(bn.StructureMember(member_type, member_name, 0 if union else offset))
        offset = max(offset, member_type.width) if union else offset + member_type.width
    return T.structure_type(f"{'union' if union else 'struct'} {name}", offset, items)


def system_types_view() -> bn.BinaryView:
    """A view with two user types and nine System Types (types Binary Ninja's analysis added).

    The exported function ``process(LIB_ARG *)`` returns ``LPLIB_RET`` (a typedef of ``LIB_RET *``), the
    variable ``g_lib`` is a ``LIB_GLOBAL_T`` enumeration and the user structure ``mine`` holds a ``LIB_INNER`` and
    points to a ``LIB_LINKED``.  Nothing refers to ``LIB_UNUSED``, ``LIB_VOID`` (a name for void) or ``LIB_HANDLE``.
    """
    bv = image_view()
    arch = bv.arch
    system = {
        "LIB_ARG": laid_out("LIB_ARG", [(INT, "a")]),
        "LIB_RET": laid_out("LIB_RET", [(INT, "r"), (INT, "s")]),
        "LPLIB_RET": T.pointer(arch, T.named_type_reference("LIB_RET", 8, STRUCT_REF)),
        "LIB_GLOBAL_T": T.enumeration_type("LIB_GLOBAL_T", 4, False, [bn.EnumerationMember("ON", 1)]),
        "LIB_INNER": laid_out("LIB_INNER", [(T.int(2, alt_name="short"), "w")]),
        "LIB_LINKED": laid_out("LIB_LINKED", [(INT, "l")]),
        "LIB_UNUSED": laid_out("LIB_UNUSED", [(INT, "u")]),
        "LIB_VOID": T.void(),
        "LIB_HANDLE": T.pointer(arch, T.void()),
    }
    for name, bn_type in system.items():
        bv.define_type(f"platform:{name}", name, bn_type)
    bv.define_user_type("mine", laid_out("mine", [
        (T.named_type_reference("LIB_INNER", 2, STRUCT_REF), "inner"),
        (T.pointer(arch, T.named_type_reference("LIB_LINKED", 4, STRUCT_REF)), "link")]))
    bv.define_user_type("alias_t", INT)
    bv.add_function(BASE + 0x1000, "process", size=0x20, return_type=T.named_type_reference("LPLIB_RET", 8),
                    params=[(T.pointer(arch, T.named_type_reference("LIB_ARG", 4, STRUCT_REF)), "arg")])
    bv.define_user_data_var(BASE + 0x3000, T.named_type_reference("LIB_GLOBAL_T", 4, ENUM_REF), "g_lib")
    return bv


REFERENCED_LAYOUTS = ("LIB_ARG", "LIB_RET", "LIB_GLOBAL_T", "LIB_INNER", "LIB_LINKED")


def test_the_types_scope_describes_user_types_and_what_the_exported_symbols_refer_to(tmp_path):
    bv = system_types_view()
    collection = collect(bv)
    keys = {info.key for info in collection.model.types}
    described = {"struct mine", "alias_t", "struct LIB_ARG", "struct LIB_RET", "LPLIB_RET", "enum LIB_GLOBAL_T",
                 "struct LIB_INNER", "struct LIB_LINKED"}
    assert described <= keys and not {"struct LIB_UNUSED", "LIB_VOID", "LIB_HANDLE"} & keys
    assert not any(collection.model.type(key).declaration for key in described)  # whole definitions
    # Counted honestly: 2 user types, 6 System Types described because exported symbols or user types refer to them,
    # 3 System Types left out.
    assert collection.type_scope == TypeScope("user", 11, 2, 6, 3)
    assert collection.incomplete == () and collection.skipped == 0
    report = export_pdb(bv, str(tmp_path / "app.pdb"))
    assert report.type_scope == collection.type_scope
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    for name in REFERENCED_LAYOUTS + ("mine",):
        assert pdb.layout(name) is not None, name  # dt finds every referenced type by name
    assert pdb.layout("mine")["members"] == [("inner", 0, "struct LIB_INNER", None, None),
                                             ("link", 2, "struct LIB_LINKED *", None, None)]
    assert pdb.layout("LIB_UNUSED") is None
    typedefs = pdb.typedefs()
    assert set(typedefs) == {"mine", "alias_t", "LPLIB_RET", *REFERENCED_LAYOUTS}
    assert pdb.type_text(typedefs["LPLIB_RET"]) == "struct LIB_RET *"
    assert {item["name"]: item["type"] for item in pdb.functions()}["process"] == "struct LIB_RET * (struct LIB_ARG *)"
    assert {item["name"]: item["type"] for item in pdb.data()}["g_lib"] == "enum LIB_GLOBAL_T"
    markdown = report.markdown()
    assert "its 2 user types, and 6 of its other types" in markdown and "3 other types" in markdown
    assert "`pdb_export.allTypes`" in markdown and "describe all 11" in markdown
    assert "types: 2 user and 6 referenced of the view's 11, 3 left out" in report.summary()


def test_export_all_types_describes_every_type_of_the_view_the_same_way(tmp_path):
    bv = system_types_view()
    collection = collect(bv, ExportOptions(all_types=True))
    keys = {info.key for info in collection.model.types}
    assert {"struct LIB_UNUSED", "LIB_VOID", "LIB_HANDLE", "struct mine", "LPLIB_RET"} <= keys
    assert collection.type_scope == TypeScope("all", 11) and collection.incomplete == ()
    report = export_pdb(bv, str(tmp_path / "all.pdb"), ExportOptions(all_types=True))
    everything = read_pdb((tmp_path / "all.pdb").read_bytes())
    typedefs = everything.typedefs()
    assert everything.layout("LIB_UNUSED") is not None and typedefs["LIB_VOID"] == cv.T_VOID
    assert everything.type_text(typedefs["LIB_HANDLE"]) == "void *"
    assert "all 11 (Export All Types is on)" in report.markdown() and "types: all 11 of the view" in report.summary()
    # Every type the default describes is described the same way with all types: no dt lookup changes.
    export_pdb(bv, str(tmp_path / "app.pdb"))
    default = read_pdb((tmp_path / "app.pdb").read_bytes())
    for name in REFERENCED_LAYOUTS + ("mine",):
        assert default.layout(name) == everything.layout(name), name
    for name, index in default.typedefs().items():
        assert default.type_text(index) == everything.type_text(typedefs[name]), name
    assert len(everything.tpi.records) > len(default.tpi.records)


def test_the_report_says_all_types_when_none_was_left_out(tmp_path, view):
    report = export_pdb(view, str(tmp_path / "app.pdb"))
    assert report.type_scope == TypeScope("user", 4, 4, 0, 0)  # every type of the view is a user type
    assert "* Named types of the view described: all 4\n" in report.markdown()
    assert "; types: all 4 of the view" in report.summary()


def test_variables_left_out_refer_to_no_type():
    collection = collect(system_types_view(), ExportOptions(include_data=False))
    assert collection.type_scope == TypeScope("user", 11, 2, 5, 4)  # LIB_GLOBAL_T only had g_lib
    assert collection.model.type("enum LIB_GLOBAL_T") is None


def test_user_types_are_told_apart_through_whichever_api_answers(monkeypatch):
    bv = system_types_view()
    expected = collect(bv).type_scope
    # The user type container cannot list its names: each name is asked instead.
    monkeypatch.setattr(bn.TypeContainer, "type_names", property(lambda self: None))
    assert collect(bv).type_scope == expected

    def no_container(self):
        raise RuntimeError("closed")

    monkeypatch.setattr(bn.BinaryView, "user_type_container", property(no_container))
    assert collect(bv).type_scope == expected
    # Neither answers: every type is described, as when all types are asked for, and the report says why.
    monkeypatch.setattr(bn.BinaryView, "is_type_auto_defined", lambda self, name: None)
    collection = collect(bv)
    assert collection.type_scope == TypeScope("unclassified", 11)
    assert {"struct LIB_UNUSED", "LIB_VOID", "LIB_HANDLE"} <= {info.key for info in collection.model.types}
    report = bn_adapter.ExportReport("x.pdb", "x.pdb", "{}", 1, ExportLevel.TYPES, WriteStats(),
                                     type_scope=collection.type_scope)
    assert "did not tell its user types from its other types" in report.markdown()
    assert "types: all 11 of the view" in report.summary()
    assert bn_adapter.ExportReport("x.pdb", "x.pdb", "{}", 1, ExportLevel.TYPES, WriteStats()).types_line() is None


def test_described_view_types_are_recognised_by_their_kind():
    bv = system_types_view()
    converter = bn_adapter._TypeConverter(bv, 8)
    assert converter.convert(T.named_type_reference("LPLIB_RET", 8)) == "LPLIB_RET"
    assert converter.describes("LPLIB_RET", bv.get_type_by_name("LPLIB_RET"))
    assert converter.describes("LIB_RET", bv.get_type_by_name("LIB_RET"))  # as "struct LIB_RET"
    assert not converter.describes("LIB_ARG", bv.get_type_by_name("LIB_ARG"))
    converter.convert(T.named_type_reference("LIB_GLOBAL_T", 4, ENUM_REF))
    assert converter.describes("LIB_GLOBAL_T", bv.get_type_by_name("LIB_GLOBAL_T"))  # as "enum LIB_GLOBAL_T"
    converter.convert(T.int(4, False))  # Binary Ninja's spelling of a 4-byte unsigned integer: a basic type
    assert "uint32_t" in converter.registry and not converter.describes("uint32_t", T.int(4, False, "unsigned int"))
    assert not converter.describes(None, INT) and not converter.describes("x", None)


def random_graph_view(seed: int) -> tuple[bn.BinaryView, dict[str, str]]:
    """A view whose 40 System Types form a random graph, linked through every position a type can take.

    Structures and unions hold earlier types by value (also in arrays and anonymous structures) and point to any
    structure, union or enumeration (cycles included); typedefs name earlier types (chains, names for void),
    pointers or pointers to functions.  Three user structures and a user typedef, three exported functions and
    three variables refer to some of them.  Returns the view and the kind of each System Type.
    """
    rng = random.Random(seed)
    bv = image_view()
    arch = bv.arch
    names = [f"T{index}" for index in range(40)]
    kinds = {name: "struct" if index == 0 else rng.choice(
        ("struct", "struct", "union", "enum", "alias", "pointer", "callback", "int", "void"))
        for index, name in enumerate(names)}
    widths: dict[str, int] = {}

    def reference(name):
        return T.named_type_reference(name, widths.get(name, 0), TAG_REFS.get(kinds[name]))

    def tag_pointer():
        target = rng.choice([name for name in names if kinds[name] in TAG_REFS])
        return T.pointer(arch, reference(target))

    def value(earlier):
        held = [name for name in earlier if widths.get(name)]
        return reference(rng.choice(held)) if held and rng.random() < 0.7 else INT

    def any_pointer(earlier):  # to any earlier type, names for void included (as LPMENUTEMPLATEW is)
        return T.pointer(arch, reference(rng.choice(earlier)) if earlier else INT)

    def member(earlier):
        roll = rng.random()
        if roll < 0.3:
            return value(earlier)
        if roll < 0.5:
            return tag_pointer()
        if roll < 0.65:
            return T.array(value(earlier), rng.randint(1, 3))
        if roll < 0.8:
            return T.structure([(tag_pointer(), "p"), (value(earlier), "v")])  # anonymous
        if roll < 0.9:
            return any_pointer(earlier)
        return T.pointer(arch, value(earlier))

    for index, name in enumerate(names):
        earlier, kind = names[:index], kinds[name]
        if kind in ("struct", "union"):
            bn_type = laid_out(name, [(member(earlier), f"m{count}") for count in range(rng.randint(1, 3))],
                               union=kind == "union")
        elif kind == "enum":
            bn_type = T.enumeration_type(name, 4, rng.random() < 0.5, [bn.EnumerationMember("A", 1)])
        elif kind == "alias":
            bn_type = reference(rng.choice(earlier))  # T0 is a structure, so there is always an earlier type
        elif kind == "pointer":
            bn_type = rng.choice((tag_pointer, lambda: T.pointer(arch, value(earlier)),
                                  lambda: any_pointer(earlier)))()
        elif kind == "callback":
            bn_type = T.pointer(arch, T.function(value(earlier), [(tag_pointer(), "a"), (value(earlier), "b")]))
        elif kind == "int":
            bn_type = T.int(2, alt_name="short") if rng.random() < 0.5 else INT
        else:
            bn_type = T.void()
        widths[name] = bn_type.width
        bv.define_type(f"platform:{name}", name, bn_type)
    for index in range(3):
        bv.define_user_type(f"U{index}", laid_out(f"U{index}", [(member(names), "a"), (member(names), "b")]))
    bv.define_user_type("U_alias", reference(rng.choice(names)))
    for index in range(3):
        bv.add_function(BASE + 0x1000 + 0x20 * index, f"f{index}", size=0x20, return_type=value(names),
                        params=[(member(names), "x"), (value(names), "y"), (any_pointer(names), "z")])
        bv.define_user_data_var(BASE + 0x3000 + 0x10 * index, value(names), f"g{index}")
    return bv, kinds


def referenced_names(bv: bn.BinaryView, roots) -> set[str]:
    """Names of the view's types that ``roots`` refer to, directly or through other types (the test's own walk)."""
    found, stack = set(), list(roots)
    while stack:
        item = stack.pop()
        if isinstance(item, bn.NamedTypeReferenceType):
            name = str(item.name)
            if name not in found and bv.get_type_by_name(name) is not None:
                found.add(name)
                stack.append(bv.get_type_by_name(name))
        elif isinstance(item, bn.PointerType):
            stack.append(item.target)
        elif isinstance(item, bn.ArrayType):
            stack.append(item.element_type)
        elif isinstance(item, bn.FunctionType):
            stack += [item.return_value] + [parameter.type for parameter in item.parameters]
        elif isinstance(item, bn.StructureType):
            stack += [entry.type for entry in item.members] + [base.type for base in item.base_structures]
    return found


@pytest.mark.parametrize("seed", range(12))
def test_every_type_an_exported_symbol_or_user_type_reaches_is_described_as_with_all_types(tmp_path, seed):
    """The reachability closure: leaving System Types out never loses one that something exported refers to."""
    bv, kinds = random_graph_view(seed)
    user = {"U0", "U1", "U2", "U_alias"}
    roots = [function.type for function in bv.functions] + [variable.type for variable in bv.data_vars.values()]
    roots += [bv.get_type_by_name(name) for name in user]
    reached = referenced_names(bv, roots) - user
    left_out = set(kinds) - reached
    collection = collect(bv)
    assert collection.type_scope == TypeScope("user", len(kinds) + len(user), len(user), len(reached), len(left_out))
    assert collection.incomplete == () and collect(bv, ExportOptions(all_types=True)).incomplete == ()
    export_pdb(bv, str(tmp_path / "app.pdb"))
    export_pdb(bv, str(tmp_path / "all.pdb"), ExportOptions(all_types=True))
    default, everything = (read_pdb((tmp_path / name).read_bytes()) for name in ("app.pdb", "all.pdb"))
    default_typedefs, all_typedefs = default.typedefs(), everything.typedefs()
    for name in sorted(reached | user):
        if kinds.get(name, "struct") in TAG_REFS and name != "U_alias":
            assert default.layout(name) is not None and default.layout(name) == everything.layout(name), name
        else:
            assert default.type_text(default_typedefs[name]) == everything.type_text(all_typedefs[name]), name
    for name in sorted(left_out):
        assert default.layout(name) is None and name not in default_typedefs, name
        assert everything.layout(name) is not None or name in all_typedefs, name
    assert [(item["name"], item["type"], item["params"]) for item in default.functions()] == [
        (item["name"], item["type"], item["params"]) for item in everything.functions()]
    assert [(item["name"], item["type"]) for item in default.data()] == [
        (item["name"], item["type"]) for item in everything.data()]


# -- export -----------------------------------------------------------------------------------------------


def test_export_pdb(tmp_path, view):
    path = str(tmp_path / "app.pdb")
    report = export_pdb(view, path)
    pdb = read_pdb((tmp_path / "app.pdb").read_bytes())
    assert pdb.info.guid == GUID and pdb.info.age == 1 and pdb.dbi.age == 1
    functions = {item["name"]: item for item in pdb.functions()}
    assert functions["add"]["type"] == "int (int, int)" and functions["add"]["params"] == [("a", "int"), ("b", "int")]
    assert functions["greet"]["rva"] == 0x1020
    assert {public.name for public in pdb.publics} >= {"add", "?greet@@YAPEBDPEBD@Z", "g_counter",
                                                       "__imp_CreateFileW"}
    assert pdb.layout("point")["members"] == [("x", 0, "int", None, None), ("y", 4, "int", None, None)]
    assert pdb.layout("color")["members"] == [("RED", 1), ("BLUE", 2)]
    assert pdb.type_text(pdb.typedefs()["DWORD"]) == "unsigned long"
    assert report.path == os.path.abspath(path) and report.pdb_name == "app.pdb"
    assert report.guid == "{" + str(GUID).upper() + "}" and report.age == 1 and report.level is ExportLevel.TYPES
    assert report.stats.procedures == 4 and dict(report.incomplete)["outside_sections"] == 1  # __dos_header
    assert "wrote" in report.summary() and "1 entries skipped" in report.summary()
    markdown = report.markdown()
    assert ".sympath+" in markdown and "could not be exported" in markdown and "below\\_image" in markdown
    assert "Described incompletely" in markdown and "PE headers" in markdown
    assert not [name for name in os.listdir(tmp_path) if name != "app.pdb"]  # no temporary file left behind


def test_export_report_notes(tmp_path):
    bv = image_view()
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState)
    report = export_pdb(bv, str(tmp_path / "other.pdb"), ExportOptions(ExportLevel.PUBLICS))
    markdown = report.markdown()
    assert "rename the file" in markdown and "Analysis was still running" in markdown
    assert report.incomplete_lines() == [] and "skipped" not in report.summary()
    for detail in range(25):
        bv.add_function(BASE - 0x100 + detail, f"under{detail}", size=1)
    report = export_pdb(bv, str(tmp_path / "app.pdb"))
    assert report.skipped == 25 and "... and 5 more" in report.markdown()
    with pytest.raises(ExportError, match="output path"):
        export_pdb(bv, "  ")


def test_write_file_atomic(tmp_path, monkeypatch):
    target = tmp_path / "out.pdb"
    write_file_atomic(str(target), b"one")
    assert target.read_bytes() == b"one"
    if sys.platform != "win32":
        os.chmod(target, 0o640)
    write_file_atomic(str(target), b"two")
    assert target.read_bytes() == b"two"
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o640
    with pytest.raises(IsADirectoryError):
        write_file_atomic(str(tmp_path), b"x")
    os.chmod(target, stat.S_IREAD)
    try:
        with pytest.raises(PermissionError):
            write_file_atomic(str(target), b"three")
    finally:
        os.chmod(target, stat.S_IREAD | stat.S_IWRITE)

    def failing_replace(source, destination):
        raise OSError("disk full")

    monkeypatch.setattr(bn_adapter.os, "replace", failing_replace)
    with pytest.raises(OSError, match="disk full"):
        write_file_atomic(str(target), b"four")
    assert target.read_bytes() == b"two" and sorted(os.listdir(tmp_path)) == ["out.pdb"]


def test_temporary_name_collisions(tmp_path, monkeypatch):
    names = iter(["aa", "aa", "bb"])
    monkeypatch.setattr(bn_adapter.secrets, "token_hex", lambda size: next(names))
    target = tmp_path / "x.pdb"
    (tmp_path / ".x.pdb.aa.tmp").write_bytes(b"planted")
    write_file_atomic(str(target), b"data")
    assert target.read_bytes() == b"data" and (tmp_path / ".x.pdb.aa.tmp").read_bytes() == b"planted"
    monkeypatch.setattr(bn_adapter.secrets, "token_hex", lambda size: "aa")
    with pytest.raises(FileExistsError):
        write_file_atomic(str(target), b"again")
    bn_adapter._discard_own_file(str(tmp_path / "never-existed"))  # tolerated


def test_export_polls_progress_while_writing_and_can_be_cancelled(tmp_path, view):
    calls = []
    export_pdb(view, str(tmp_path / "app.pdb"), progress=calls.append)
    writing = calls[calls.index("writing the PDB"):calls.index("saving the file")]
    assert {"describing the types", "building the symbol hash tables", "laying out the file"} <= set(writing)
    for text in ("describing the types", "laying out the file"):
        target = tmp_path / f"cancelled-{text.split()[0]}.pdb"

        def cancel(message, text=text):
            if message == text:
                raise ExportCancelled("cancelled")

        with pytest.raises(ExportCancelled):
            export_pdb(view, str(target), progress=cancel)
        assert not target.exists()
    assert sorted(os.listdir(tmp_path)) == ["app.pdb"]  # nothing half-written is left behind


def test_the_report_warns_that_shortened_names_can_look_alike():
    report = bn_adapter.ExportReport("x.pdb", "x.pdb", "{}", 1, ExportLevel.TYPES, WriteStats(),
                                     incomplete=(("names_cut", 2),))
    (line,) = report.incomplete_lines()
    assert line.endswith(": 2") and "as the same name" in line and "digest of the whole name" in line


def test_export_reports_names_debuggers_may_shorten(tmp_path):
    bv = image_view()
    bv.add_function(BASE + 0x1000, "n" * 2500, size=4)
    report = export_pdb(bv, str(tmp_path / "app.pdb"))
    assert dict(report.incomplete)["names_long"] == 1
    assert any("2000 characters" in line and ": 1" in line for line in report.incomplete_lines())
