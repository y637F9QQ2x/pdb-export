"""Round trips: every PDB the writer produces is re-read by the pure reader and compared with the model."""

from __future__ import annotations

import hashlib
import random
import uuid
from collections import Counter

import pytest
from samples import GUID, SECTIONS, sample_model

from pdb_export.core import codeview as cv
from pdb_export.core import tpi
from pdb_export.core.errors import ExportError
from pdb_export.core.info import FEATURE_VC140, PDB_VERSION_VC70
from pdb_export.core.models import (
    DataSymbol,
    Enumerator,
    ExportLevel,
    Function,
    Member,
    PdbModel,
    Section,
    TypeInfo,
    TypeKind,
)
from pdb_export.core.reader import read_pdb
from pdb_export.core.writer import (
    STREAM_GLOBALS,
    STREAM_MODULE,
    STREAM_NAMES,
    STREAM_PUBLICS,
    STREAM_SECTION_HEADERS,
    STREAM_SYMBOLS,
    STREAM_TPI_HASH,
    DEBUGGER_NAME_LIMIT,
    PROGRESS_EVERY,
    WriteStats,
    write_pdb,
)

K = TypeKind


@pytest.fixture(scope="module")
def full():
    result = write_pdb(sample_model())
    return result, read_pdb(result.data)


def test_identity_matches_the_model(full):
    result, pdb = full
    assert pdb.info.version == PDB_VERSION_VC70
    assert pdb.info.guid == GUID and pdb.info.age == 3 and pdb.info.signature == 0x5F000000
    assert pdb.info.named_streams == {"/names": STREAM_NAMES}
    assert pdb.info.features == (FEATURE_VC140,)
    assert pdb.dbi.age == 3 and pdb.dbi.machine == 0x8664
    assert (pdb.dbi.globals_stream, pdb.dbi.publics_stream, pdb.dbi.symbols_stream) == (
        STREAM_GLOBALS, STREAM_PUBLICS, STREAM_SYMBOLS)
    assert pdb.dbi.debug_streams[5] == STREAM_SECTION_HEADERS
    assert pdb.names == {}
    assert len(result.data) % 4096 == 0 and pdb.msf.block_size == 4096


def test_section_headers_are_copied(full):
    _, pdb = full
    assert [(header.name, header.virtual_address, header.virtual_size, header.characteristics)
            for header in pdb.section_headers] == [
        (section.name, section.virtual_address, section.virtual_size, section.characteristics) for section in SECTIONS]
    assert pdb.section_headers[0].raw == SECTIONS[0].header_bytes()
    contributions = [(item.section, item.offset, item.size, item.characteristics, item.module)
                     for item in pdb.dbi.contributions]
    assert contributions == [(1, 0, 0x800, 0x60000020, 0), (2, 0, 0x400, 0x40000040, 0), (3, 0, 0x200, 0xC0000040, 0)]
    assert [entry[1] for entry in pdb.dbi.section_map] == [1, 2, 3, 4]
    assert pdb.dbi.section_map[-1] == (0x208, 4, 0, 0xFFFFFFFF)
    assert pdb.dbi.section_map[0][0] == 0x10D  # read, execute, 32-bit, selector


def test_publics_cover_functions_and_data(full):
    _, pdb = full
    publics = {public.name: (public.rva, public.is_function) for public in pdb.publics}
    assert publics["add"] == (0x1000, True)
    assert publics["?greet@Greeter@@QEAAPEBDPEBD@Z"] == (0x1020, True)
    assert "Greeter::greet" not in publics
    assert publics["g_counter"] == (0x3000, False)
    assert publics["g_message"] == (0x2000, False)
    assert publics["g_untyped"] == (0x3080, False)
    assert len(publics) == len(pdb.publics) == 9 + 15
    mapped = [pdb.symbol_records[0].offset]  # the address map's order is checked by the reader itself
    assert len(pdb.public_address_map) == len(pdb.publics) and mapped


def test_functions_have_prototypes_and_parameters(full):
    _, pdb = full
    functions = {item["name"]: item for item in pdb.functions()}
    assert functions["add"]["rva"] == 0x1000 and functions["add"]["length"] == 0x20
    assert functions["add"]["type"] == "int (int, int)"
    assert functions["add"]["params"] == [("a", "int"), ("b", "int")]
    assert functions["Greeter::greet"]["type"] == "char const * (char const *)"
    assert functions["Greeter::greet"]["params"] == [("who", "char const *")]
    assert functions["move"]["type"] == "void (struct point *, int)"
    assert functions["move"]["params"] == [("arg1", "struct point *"), ("arg2", "int")]
    assert functions["sum"]["type"] == "int (int, ...)"
    assert functions["sum"]["params"] == [("count", "int")]
    assert functions["helper"]["type"] == "void ()" and functions["helper"]["local"]
    assert functions["fatal"]["type"] == "<no type>" and functions["fatal"]["flags"] == cv.PROC_NEVER_RETURNS
    assert functions["unknown_type"]["type"] == "<no type>" and functions["data_typed"]["type"] == "<no type>"
    assert functions["too_long"]["length"] == 0x10  # cut at the end of .text
    convention = pdb.type_record(functions["sum"]["type_index"]).fields["convention"]
    assert convention == cv.CALL_NEAR_STD


def test_procedure_references_point_at_the_records(full):
    _, pdb = full
    references = pdb.procedure_refs()
    assert len(references) == 9
    for reference in references:
        assert reference["module"] == 0 and reference["target"] is not None
        assert reference["target"].name == reference["name"]
        assert reference["target"].kind in (cv.S_GPROC32, cv.S_LPROC32)
    module = pdb.dbi.modules[0]
    assert module.name == "sample.obj" and module.stream == STREAM_MODULE
    assert module.symbols[0].kind == cv.S_OBJNAME and module.symbols[1].kind == cv.S_COMPILE3
    for entry, _, scope in pdb.procedures():
        end = entry.fields["end"]
        closing = next(symbol for symbol in module.symbols if symbol.offset == end)
        assert closing.kind == cv.S_END
        assert all(item.kind == cv.S_LOCAL for item in scope[:-1])


def test_data_symbols_and_types(full):
    _, pdb = full
    data = {item["name"]: item for item in pdb.data()}
    assert set(data) == {"g_counter", "g_origin", "g_head", "g_flags", "g_number", "g_color", "g_table", "g_message",
                         "g_shape", "g_static", "g_opaque", "g_callback", "g_holder", "g_odd"}
    assert data["g_counter"] == {"name": "g_counter", "rva": 0x3000, "type": "int", "type_index": cv.T_INT4,
                                 "local": False}
    assert data["g_origin"]["type"] == "struct point"
    assert data["g_table"]["type"] == "int[3][2]"
    assert data["g_message"]["type"] == "char const *"
    assert data["g_static"]["local"] and data["g_static"]["type"] == "unsigned long"
    assert data["g_opaque"]["type"] == "struct opaque *"
    assert data["g_callback"]["type"] == "int (int, int) *"
    assert data["g_shape"]["type"] == "class shape"
    assert data["g_odd"]["type"] == "unsigned char[3]"  # no 3-byte integer type: described as its bytes


def test_user_type_layouts(full):
    _, pdb = full
    assert pdb.layout("point") == {"kind": cv.LF_STRUCTURE, "size": 8, "count": 2,
                                   "members": [("x", 0, "int", None, None), ("y", 4, "int", None, None)]}
    flags = pdb.layout("flags")
    assert flags["members"] == [("a", 0, "unsigned int", 0, 3), ("b", 0, "unsigned int", 3, 5),
                                ("c", 0, "unsigned int", 8, 1), ("d", 4, "int", None, None)]
    number = pdb.layout("number")
    assert number["kind"] == cv.LF_UNION and number["size"] == 8
    assert number["members"][2] == ("raw", 0, "unsigned char[8]", None, None)
    node = pdb.layout("node")
    assert node["members"][0] == ("next", 0, "struct node *", None, None)
    color = pdb.layout("color")
    assert color["members"] == [("RED", 1), ("BLUE", 40), ("NEG", -3), ("BIG", 0x12345678)]
    assert color["underlying"] == "int"
    assert pdb.layout("small")["underlying"] == "unsigned char"
    shape = pdb.layout("shape")
    assert shape["kind"] == cv.LF_CLASS and shape["members"][0] == (None, 0, "struct point", None, None)
    assert pdb.layout("packed")["members"][1] == ("value", 1, "int", None, None)
    holder = pdb.layout("holder")
    assert holder["members"] == [("anon", 0, "struct <unnamed-tag>", None, None)]
    assert pdb.layout("opaque") is None and pdb.layout("later") is None  # declarations only
    typedefs = pdb.typedefs()
    assert pdb.type_text(typedefs["point_t"]) == "struct point"
    assert typedefs["DWORD"] == cv.T_ULONG
    assert "<unnamed-tag>" not in typedefs and "opaque" not in typedefs
    for name in ("point", "node", "flags", "number", "shape", "color", "small", "packed", "holder"):
        assert pdb.type_text(typedefs[name]).endswith(name)


def test_type_hash_stream(full):
    _, pdb = full
    assert pdb.tpi.hash_stream == STREAM_TPI_HASH
    assert len(pdb.tpi.hash_values) == len(pdb.tpi.records)
    assert pdb.tpi.index_offsets[0] == (0x1000, 0)
    assert pdb.ipi.records == () and pdb.ipi.hash_stream is None


def test_stats(full):
    result, pdb = full
    stats = result.stats
    assert stats.publics == len(pdb.publics) and stats.procedures == 9 and stats.data_symbols == 14
    assert stats.type_records == len(pdb.tpi.records) and stats.typedefs == len(pdb.typedefs())
    assert stats.unresolved_types >= 2  # "not a type" and "missing"
    assert stats.types_not_described == 1  # int24_t (no 3-byte integer)
    assert stats.outside_sections == 0 and stats.names_cut == 0
    assert stats.incomplete() == {"unresolved_types": stats.unresolved_types, "types_not_described": 1}


def test_publics_level_has_no_types_or_procedures():
    result = write_pdb(sample_model(), ExportLevel.PUBLICS)
    pdb = read_pdb(result.data)
    assert pdb.functions() == [] and pdb.data() == [] and pdb.tpi.records == ()
    assert pdb.tpi.hash_stream is None
    assert len(pdb.publics) == 24
    assert result.stats == WriteStats(publics=24)


def test_prototypes_level_names_aggregates_without_members():
    pdb = read_pdb(write_pdb(sample_model(), "prototypes").data)
    data = {item["name"]: item["type"] for item in pdb.data()}
    assert data["g_origin"] == "struct point"
    assert pdb.layout("point") is None and pdb.typedefs() == {}
    record = pdb.type_record(next(item["type_index"] for item in pdb.data() if item["name"] == "g_origin"))
    assert record.fields["properties"] & cv.PROP_FWDREF
    assert {item["name"]: item["type"] for item in pdb.functions()}["add"] == "int (int, int)"


@pytest.mark.parametrize("machine", [0x14C, 0x1C4, 0xAA64, 0xA641])
def test_other_machines(machine):
    model = sample_model(machine)
    pdb = read_pdb(write_pdb(model).data)
    assert pdb.dbi.machine == machine
    data = {item["name"]: item for item in pdb.data()}
    pointer = pdb.type_record(pdb.find_type("node").index)
    assert pointer is not None
    node = pdb.layout("node")
    assert node["size"] == model.type("struct node").size
    if machine in (0x14C, 0x1C4):
        assert data["g_message"]["type_index"] >= 0x1000  # pointer to a modifier: an LF_POINTER record
        attributes = pdb.type_record(data["g_message"]["type_index"]).fields["attributes"]
        assert attributes == cv.PTR_NEAR32 | (4 << 13)


def test_simple_pointer_types():
    types = (TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("int*", K.POINTER, 8, target="int"),
             TypeInfo("void*", K.POINTER, 0), TypeInfo("int* __ptr32", K.POINTER, 4, target="int"))
    data = (DataSymbol("a", 0x3000, "int*"), DataSymbol("b", 0x3008, "void*"), DataSymbol("c", 0x3010, "int* __ptr32"))
    pdb = read_pdb(write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, data=data, types=types)).data)
    indices = {item["name"]: item["type_index"] for item in pdb.data()}
    assert indices["a"] == 0x0674 and indices["b"] == 0x0603
    record = pdb.type_record(indices["c"])
    assert record.kind == cv.LF_POINTER and record.fields["attributes"] == cv.PTR_NEAR32 | (4 << 13)


def test_a_typedef_of_void_gets_a_typedef_record_naming_void():
    """Binary Ninja keeps some types it cannot describe (and Windows' MENUTEMPLATEW) as names for void."""
    types = (TypeInfo("void", K.VOID, 0, "void"), TypeInfo("MENUTEMPLATEW", K.TYPEDEF, name="MENUTEMPLATEW",
                                                            target="void"),
             TypeInfo("LPMENUTEMPLATEW", K.POINTER, 8, target="MENUTEMPLATEW"))
    data = (DataSymbol("g_menu", 0x3000, "LPMENUTEMPLATEW"),)
    result = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, data=data, types=types))
    pdb = read_pdb(result.data)
    assert pdb.typedefs() == {"MENUTEMPLATEW": cv.T_VOID}  # an S_UDT of T_VOID (0x0003), as cdb shows "void"
    assert {item["name"]: item["type"] for item in pdb.data()}["g_menu"] == "void *"
    assert result.stats.incomplete() == {}


def test_symbols_outside_every_section_are_left_out():
    functions = (Function("in_header", 0x10, 4), Function("inside", 0x1000, 4))
    data = (DataSymbol("past_end", 0x9000, "int"),)
    result = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, functions, data, (TypeInfo("int", K.SIGNED, 4, "int"),)))
    assert result.stats.outside_sections == 2
    pdb = read_pdb(result.data)
    assert [public.name for public in pdb.publics] == ["inside"]


def test_long_names_are_cut_without_splitting_characters():
    name = "\u00e9" * 3000  # 6000 UTF-8 bytes
    result = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, (Function(name, 0x1000, 4),)))
    pdb = read_pdb(result.data)
    assert result.stats.names_cut == 3  # public, procedure and procedure reference
    assert pdb.publics[0].name == "\u00e9" * 2000


def test_duplicate_publics_are_written_once():
    functions = (Function("twin", 0x1000, 4), Function("twin", 0x1000, 8), Function("twin", 0x1010, 4))
    pdb = read_pdb(write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, functions), "publics").data)
    assert sorted(public.rva for public in pdb.publics) == [0x1000, 0x1010]


def test_empty_model():
    result = write_pdb(PdbModel(uuid.UUID(int=0), 0, 0x8664, ()))
    pdb = read_pdb(result.data)
    assert pdb.publics == () and pdb.globals == () and pdb.functions() == [] and pdb.section_headers == ()
    assert pdb.dbi.contributions == () and pdb.dbi.modules[0].section == 0xFFFF
    assert result.stats == WriteStats()


def test_zero_sized_sections_get_no_contribution():
    sections = (Section(".text", 0x1000, 0x100), Section(".empty", 0x2000, 0))
    pdb = read_pdb(write_pdb(PdbModel(GUID, 1, 0x8664, sections)).data)
    assert [item.section for item in pdb.dbi.contributions] == [1]


def test_many_symbols_share_hash_buckets():
    functions = tuple(Function(f"f{index}", 0x1000 + index, 1) for index in range(5000))
    sections = (Section(".text", 0x1000, 0x2000, 0x60000020),)
    pdb = read_pdb(write_pdb(PdbModel(GUID, 1, 0x8664, sections, functions), "publics").data)
    assert len(pdb.publics) == 5000
    assert [public.rva for public in sorted(pdb.publics, key=lambda public: public.rva)] == list(
        range(0x1000, 0x1000 + 5000))


def test_level_validation():
    model = sample_model()
    with pytest.raises(ExportError, match="unknown export level"):
        write_pdb(model, "everything")
    with pytest.raises(ExportError, match="unknown export level"):
        write_pdb(model, 3)  # type: ignore[arg-type]
    with pytest.raises(ExportError, match="PdbModel"):
        write_pdb("model")  # type: ignore[arg-type]


def test_output_is_deterministic():
    assert write_pdb(sample_model()).data == write_pdb(sample_model()).data


def test_shortened_type_names_keep_two_long_names_apart():
    prefix = "std::map<" + "x" * 5000
    types = (TypeInfo("int", K.SIGNED, 4, "int"),
             TypeInfo("struct a", K.STRUCT, 4, prefix + ",A>", members=(Member("a", 0, "int"),)),
             TypeInfo("struct b", K.STRUCT, 8, prefix + ",B>", members=(Member("b", 4, "int"),)),
             TypeInfo("struct b*", K.POINTER, 8, target="struct b"),
             TypeInfo("struct holder", K.STRUCT, 24, "holder", members=(
                 Member("first", 0, "struct a"), Member("second", 4, "struct b"), Member("link", 16, "struct b*"))))
    result = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, data=(DataSymbol("g", 0x3000, "struct holder"),),
                                types=types))
    # Each long name is cut in its forward reference, its definition and its typedef record.
    assert result.stats.names_cut == 6
    pdb = read_pdb(result.data)
    first, second, link = pdb.field_list(pdb.find_type("holder").fields["field"])
    pointed = pdb.type_record(link.type_index).fields["type"]
    a, b, c = (pdb.type_record(pdb.resolve(index)) for index in (first.type_index, second.type_index, pointed))
    assert (a.fields["size"], b.fields["size"]) == (4, 8) and c is b  # never the other type of the same prefix
    for record, whole in ((a, prefix + ",A>"), (b, prefix + ",B>")):
        name = record.fields["raw_name"]
        digest = hashlib.sha256(whole.encode()).hexdigest()[:tpi.NAME_DIGEST_DIGITS]
        assert len(name) == tpi.MAX_RECORD_NAME and name == whole.encode()[:len(name) - 17] + b"#" + digest.encode()
    assert pdb.layout(a.fields["name"])["members"] == [("a", 0, "int", None, None)]
    assert pdb.type_text(first.type_index) == "struct " + a.fields["name"]


def by_value_chain(count: int, shape: str) -> PdbModel:
    """``S0`` holds ``S1`` by value, ``S1`` holds ``S2``... (as a member, a one-element array or a base class)."""
    types = [TypeInfo("int", K.SIGNED, 4, "int")]
    for position in range(count):
        size = 4 * (count - position)
        members = [Member("v", size - 4 if shape == "base" else 0, "int")]
        inner = f"struct S{position + 1}"
        if position + 1 < count and shape == "member":
            members.append(Member("inner", 4, inner))
        elif position + 1 < count and shape == "array":
            types.append(TypeInfo(f"{inner}[1]", K.ARRAY, size - 4, target=inner, count=1))
            members.append(Member("inner", 4, f"{inner}[1]"))
        elif position + 1 < count:
            members.insert(0, Member(None, 0, inner, base_class=True))
        types.append(TypeInfo(f"struct S{position}", K.STRUCT, size, f"S{position}", members=tuple(members)))
    return PdbModel(GUID, 1, 0x8664, SECTIONS, data=(DataSymbol("g_head", 0x3000, "struct S0"),), types=tuple(types))


@pytest.mark.parametrize("shape", ["member", "array", "base"])
def test_deep_chains_of_named_structures_held_by_value_are_never_cut(shape):
    count = 80  # deeper than MAX_TYPE_DEPTH (64)
    result = write_pdb(by_value_chain(count, shape))
    assert result.stats.types_not_described == 0 and result.stats.incomplete() == {}
    pdb = read_pdb(result.data)
    definitions = [record.fields["name"] for record in pdb.tpi.records
                   if record.kind == cv.LF_STRUCTURE and not record.fields["properties"] & cv.PROP_FWDREF]
    assert sorted(definitions) == sorted(f"S{position}" for position in range(count))  # each written once
    # Follow the chain from the variable to its tail, the way a debugger's "dt -r" does: by name, through the
    # forward reference each structure holds.
    index = next(item["type_index"] for item in pdb.data() if item["name"] == "g_head")
    for position in range(count):
        record = pdb.type_record(pdb.resolve(index))
        assert record.fields["name"] == f"S{position}" and not record.fields["properties"] & cv.PROP_FWDREF
        assert record.fields["size"] == pdb.type_size(index) == 4 * (count - position)
        members = pdb.field_list(record.fields["field"])
        if position + 1 == count:
            assert pdb.layout(f"S{position}")["members"] == [("v", 0, "int", None, None)]
            break
        link = members[0] if shape == "base" else members[1]
        index = link.type_index
        if shape == "array":
            assert pdb.type_text(index) == f"struct S{position + 1}[1]" and pdb.type_size(index) == 4 * (
                count - position - 1)
            index = pdb.type_record(index).fields["element"]
        assert pdb.type_record(index).fields["properties"] & cv.PROP_FWDREF  # held by name, not nested
    else:
        pytest.fail("the chain ended early")


def progress_model() -> PdbModel:
    count = 3 * PROGRESS_EVERY  # several progress intervals in every loop
    functions = tuple(Function(f"f{index}", 0x1000 + index % 0x800, 1, "int(int, int)", param_names=("a", "b"))
                      for index in range(count))
    data = tuple(DataSymbol(f"g{index}", 0x3000 + index % 0x200, "int") for index in range(count))
    return sample_model(functions=functions, data=data)


def test_write_reports_progress_in_every_phase():
    model = progress_model()
    calls: list[str] = []
    result = write_pdb(model, progress=calls.append)
    assert set(calls) == {
        "describing the types", "describing the function types", "describing the variable types",
        "describing the named types", "writing the function records", "writing the variable records",
        "building the module symbols", "building the global symbols", "building the symbol records",
        "building the symbol hash tables", "hashing the symbol names", "sorting the symbol hash table",
        "building the public address map", "building the type hash stream", "laying out the file"}
    for text in ("writing the function records", "writing the variable records", "building the module symbols",
                 "describing the function types", "hashing the symbol names"):
        assert calls.count(text) >= 3, text  # polled inside the loop, not only once per phase
    assert result.data == write_pdb(model).data  # the callback changes nothing


def test_write_can_be_stopped_in_every_phase():
    model = progress_model()
    calls: list[str] = []
    write_pdb(model, progress=calls.append)
    stops = sorted({calls.index(text) for text in calls} | {len(calls) - 1})

    class Stop(Exception):
        pass

    for stop_at in stops:
        seen: list[str] = []

        def progress(text, seen=seen, stop_at=stop_at):
            seen.append(text)
            if len(seen) > stop_at:
                raise Stop(text)

        with pytest.raises(Stop):
            write_pdb(model, progress=progress)
        assert len(seen) == stop_at + 1


def test_names_longer_than_the_debugger_limit_are_counted():
    limit = DEBUGGER_NAME_LIMIT
    astral = "\U0001F600" * (limit // 2 - 1) + "xyz"  # fewer characters than the limit, more UTF-16 units
    functions = (Function("a" * (limit + 1), 0x1000, 4, "int(int, int)", param_names=("p" * (limit + 5), "b")),
                 Function("b" * limit, 0x1010, 4), Function(astral, 0x1020, 4))
    data = (DataSymbol("d" * (limit + 1), 0x3000, "int"),)
    types = (TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("int(int, int)", K.FUNCTION, target="int",
                                                             params=("int", "int")),
             TypeInfo("t" * (limit + 1), K.TYPEDEF, name="t" * (limit + 1), target="int"))
    result = write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, functions, data, types))
    assert result.stats.names_long == 5  # distinct names: a..., p..., the astral one, d... and t...
    assert result.stats.names_cut == 0 and result.stats.incomplete() == {"names_long": 5}
    assert write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, (Function("b" * limit, 0x1000, 4),))).stats.names_long == 0



#: The positions one named type can hold the next one in.
LINKS = ("member", "base", "array", "pointer", "parameter", "return", "const", "typedef")


def linked_named_types(rng: random.Random, count: int) -> tuple[PdbModel, dict[str, list[tuple]]]:
    """``count`` named structures and classes, ``S0`` to ``S<count - 1>``.  Each holds an int, an enumeration of its
    own and the next one twice: through a function pointer that takes or returns it by value (the position that
    nests deepest when a definition is described in place), and through a random position.  Now and then it also
    holds others (earlier, later or itself), each through a random position: by value, as a base class, in an
    array, through a pointer, as a function pointer's parameter or return type, const, or through a typedef.  The
    chain is far longer than MAX_TYPE_DEPTH.  Returns the model and the layout the reader must find for each
    name."""
    kinds = [rng.choice((K.STRUCT, K.CLASS)) for _ in range(count)]
    keyword = {K.STRUCT: "struct", K.CLASS: "class"}
    types: dict[str, TypeInfo] = {"int": TypeInfo("int", K.SIGNED, 4, "int")}

    def add(info: TypeInfo) -> str:
        types[info.key] = info
        return info.key

    def named(target: int) -> tuple[str, str]:
        return f"{keyword[kinds[target]]} S{target}", f"{keyword[kinds[target]]} S{target}"

    def position(link: str, target: int) -> tuple[str, str]:
        """The type key a member of this kind of link has, and how the reader renders it."""
        key, text = named(target)
        if link == "array":
            return add(TypeInfo(f"{key}[2]", K.ARRAY, 32, target=key, count=2)), f"{text}[2]"
        if link == "pointer":
            return add(TypeInfo(f"{key}*", K.POINTER, 8, target=key)), f"{text} *"
        if link == "parameter":
            function = add(TypeInfo(f"void({key})", K.FUNCTION, params=(key,)))
            return add(TypeInfo(f"void(*)({key})", K.POINTER, 8, target=function)), f"void ({text}) *"
        if link == "return":
            function = add(TypeInfo(f"{key}()", K.FUNCTION, target=key))
            return add(TypeInfo(f"{key}(*)()", K.POINTER, 8, target=function)), f"{text} () *"
        if link == "const":
            return add(TypeInfo(f"{key} const", K.MODIFIER, target=key, const=True)), f"{text} const"
        if link == "typedef":  # a typedef has no record: the member refers to what it names
            return add(TypeInfo(f"T{target}", K.TYPEDEF, name=f"T{target}", target=key)), text
        return key, text

    layouts: dict[str, list[tuple]] = {}
    for number in range(count):
        enumeration = add(TypeInfo(f"enum E{number}", K.ENUM, 4, f"E{number}", target="int",
                                   enumerators=(Enumerator(f"V{number}", number),)))
        members = [Member("v", 0, "int"), Member("e", 4, enumeration)]
        layout = [("v", 0, "int", None, None), ("e", 4, f"enum E{number}", None, None)]
        following = [(rng.choice(("parameter", "return")), number + 1), (rng.choice(LINKS), number + 1)]
        targets = (following if number + 1 < count else []) + [(rng.choice(LINKS), rng.randrange(count))
                                                               for _ in range(rng.randrange(3))]
        for offset, (link, target) in enumerate(targets, 1):
            key, text = position(link, target)
            name = None if link == "base" else f"m{offset}"
            members.append(Member(name, 8 * offset, key, base_class=link == "base"))
            layout.append((name, 8 * offset, text, None, None))
        add(TypeInfo(named(number)[0], kinds[number], 16, f"S{number}", members=tuple(members)))
        layouts[f"S{number}"] = layout
    head, _ = named(0)
    alias, _ = position("typedef", 0)
    constant, _ = position("const", 0)
    taken, _ = named(count // 2)
    made, _ = named(count - 1)
    data = (DataSymbol("g_head", 0x3000, head), DataSymbol("g_alias", 0x3010, alias),
            DataSymbol("g_const", 0x3020, constant))
    functions = (Function("take", 0x1000, 4, add(TypeInfo(f"void({taken})", K.FUNCTION, params=(taken,)))),
                 Function("make", 0x1010, 4, add(TypeInfo(f"{made}()", K.FUNCTION, target=made))))
    return PdbModel(GUID, 1, 0x8664, SECTIONS, functions, data, tuple(types.values())), layouts


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_named_types_linked_through_every_position_are_never_cut(seed):
    """A random graph of 150 named types linked through every kind of position, read back: each is defined once,
    with every member, and every link names the next type, however deep the chain goes."""
    count = 150
    model, layouts = linked_named_types(random.Random(seed), count)
    result = write_pdb(model)
    assert result.stats.types_not_described == 0 and result.stats.incomplete() == {}
    pdb = read_pdb(result.data)
    defined = Counter(record.fields["name"] for record in pdb.tpi.records
                      if record.kind in cv.TAG_LEAVES and not record.fields["properties"] & cv.PROP_FWDREF)
    assert defined == Counter({**{f"S{n}": 1 for n in range(count)}, **{f"E{n}": 1 for n in range(count)}})
    for name, layout in layouts.items():
        found = pdb.layout(name)
        assert found["size"] == 16 and found["members"] == layout, name
    head = model.data[0].type_key  # "struct S0" or "class S0"
    data = {item["name"]: item["type"] for item in pdb.data()}
    assert data == {"g_head": head, "g_alias": head, "g_const": f"{head} const"}
    functions = {item["name"]: (item["type"], item["params"]) for item in pdb.functions()}
    taken, made = model.functions[0].type_key[5:-1], model.functions[1].type_key[:-2]
    assert functions == {"take": (f"void ({taken})", [("arg1", taken)]), "make": (f"{made} ()", [])}
    assert pdb.budget.cuts == []
