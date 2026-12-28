"""Model validation: every invalid input raises ExportError with a clear message."""

from __future__ import annotations

import uuid

import pytest
from samples import GUID, SECTIONS, sample_model

from pdb_export.core.errors import ExportError
from pdb_export.core.models import (
    MAX_NAME_BYTES,
    SECTION_HEADER_SIZE,
    DataSymbol,
    Enumerator,
    Function,
    Member,
    PdbModel,
    Section,
    TypeInfo,
    TypeKind,
    type_map,
    validate_name,
)

K = TypeKind


def test_validate_name():
    assert validate_name("main") == "main"
    for value, message in ((1, "must be a string"), ("", "must not be empty"), ("a\x00b", "NUL"),
                           ("\ud800", "lone surrogate"), ("x" * (MAX_NAME_BYTES + 1), "longer than")):
        with pytest.raises(ExportError, match=message):
            validate_name(value)


def test_section():
    section = Section(".text", 0x1000, 0x200, 0x60000020)
    header = section.header_bytes()
    assert len(header) == SECTION_HEADER_SIZE and header[:8] == b".text\x00\x00\x00"
    assert int.from_bytes(header[8:12], "little") == 0x200 and int.from_bytes(header[12:16], "little") == 0x1000
    assert int.from_bytes(header[36:40], "little") == 0x60000020 and section.end == 0x1200
    raw = bytes(range(40))
    assert Section("x", 0, 1, 0, bytearray(raw)).header_bytes() == raw
    assert Section(".longname", 0, 1).header_bytes()[:8] == b".longnam"
    for kwargs, message in (({"name": "a\x00"}, "without NUL"), ({"name": 1}, "without NUL"),
                            ({"virtual_address": -1}, "outside the range"), ({"virtual_size": 1 << 32}, "outside"),
                            ({"virtual_address": 0xFFFFFF00, "virtual_size": 0x200}, "past the 32-bit"),
                            ({"header": b"short"}, "40 bytes"), ({"characteristics": True}, "must be an integer")):
        fields = {"name": ".x", "virtual_address": 0x1000, "virtual_size": 0x10, **kwargs}
        with pytest.raises(ExportError, match=message):
            Section(**fields)


def test_members_and_enumerators():
    assert Member("a", 4, "int", 3, 5).bit_position == 5
    assert Member(None, 0, "struct base", base_class=True).base_class
    for args, kwargs, message in (
            (("a", -1, "int"), {}, "outside the range"), (("a", 0, "int", 256), {}, "outside the range"),
            (("a", 0, "int", 0, 3), {}, "only bit-field members"), ((None, 0, "int"), {}, "needs a name"),
            (("a", 0, "int"), {"base_class": True}, "base-class member"),
            (("a", 0, ""), {}, "must not be empty"), (("a", 0, "int"), {"base_class": 1}, "must be a bool")):
        with pytest.raises(ExportError, match=message):
            Member(*args, **kwargs)
    assert Enumerator("A", -(1 << 63)).value == -(1 << 63)
    with pytest.raises(ExportError, match="outside the range"):
        Enumerator("A", 1 << 64)


@pytest.mark.parametrize("kwargs, message", [
    ({"key": "t", "kind": "struct"}, "kind must be a TypeKind"),
    ({"key": "t", "kind": K.SIGNED, "size": 4, "target": "int"}, "has no target"),
    ({"key": "t", "kind": K.STRUCT}, "needs a name"),
    ({"key": "t", "kind": K.MODIFIER, "target": "int"}, "const, volatile or both"),
    ({"key": "t", "kind": K.POINTER, "const": True}, "only modifiers"),
    ({"key": "t", "kind": K.ARRAY}, "needs a target"),
    ({"key": "t", "kind": K.TYPEDEF, "name": "t"}, "needs a target"),
    ({"key": "t", "kind": K.POINTER, "count": 1}, "only arrays"),
    ({"key": "t", "kind": K.ARRAY, "target": "int", "count": -1}, "outside the range"),
    ({"key": "t", "kind": K.POINTER, "params": ("int",)}, "only function types"),
    ({"key": "t", "kind": K.FUNCTION, "calling_convention": "pascal"}, "unknown calling convention"),
    ({"key": "t", "kind": K.ENUM, "name": "e", "members": (Member("a", 0, "int"),)}, "only structures"),
    ({"key": "t", "kind": K.STRUCT, "name": "s", "enumerators": (Enumerator("A", 1),)}, "only enumerations"),
    ({"key": "t", "kind": K.TYPEDEF, "name": "t", "target": "int", "declaration": True}, "can be declarations"),
    ({"key": "t", "kind": K.STRUCT, "name": "s", "declaration": True, "members": (Member("a", 0, "int"),)},
     "a declaration has no members"),
    ({"key": "t", "kind": K.ENUM, "name": "e", "packed": True}, "can be packed"),
    ({"key": "t", "kind": K.TYPEDEF, "name": "t", "target": "int", "anonymous": True}, "can be anonymous"),
    ({"key": "t", "kind": K.STRUCT, "name": "s", "declaration": True, "anonymous": True}, "can be anonymous"),
    ({"key": "t", "kind": K.STRUCT, "name": "s", "members": [1]}, "not a Member"),
    ({"key": "t", "kind": K.STRUCT, "name": "s", "members": "ab"}, "must be a tuple"),
    ({"key": "t", "kind": K.FUNCTION, "params": ("int",) * 1025}, "more than 1024"),
    ({"key": "t", "kind": K.FUNCTION, "variadic": 1}, "must be a bool"),
])
def test_type_validation(kwargs, message):
    with pytest.raises(ExportError, match=message):
        TypeInfo(**kwargs)


def test_type_references():
    info = TypeInfo("f", K.FUNCTION, target="int", params=("char*", "long"))
    assert info.references() == ("int", "char*", "long")
    aggregate = TypeInfo("struct s", K.STRUCT, 8, "s", members=(Member("a", 0, "int"), Member("b", 4, "float")))
    assert aggregate.references() == ("int", "float")
    assert TypeInfo("void", K.VOID).references() == ()


def test_functions_and_data():
    function = Function("f", 0x1000, 0x10, "int()", "?f@@YAHXZ", param_names=["a"])
    assert function.public == "?f@@YAHXZ" and function.param_names == ("a",)
    assert Function("g", 0).public == "g"
    assert DataSymbol("d", 0x2000, public_name="_d").public == "_d" and DataSymbol("e", 0).public == "e"
    for call, message in ((lambda: Function("f", 1 << 32), "outside the range"),
                          (lambda: Function("f", 0, -1), "outside the range"),
                          (lambda: Function("f", 0, local=1), "must be a bool"),
                          (lambda: Function("f", 0, noreturn=None), "must be a bool"),
                          (lambda: Function("f", 0, param_names=("",)), "must not be empty"),
                          (lambda: Function("f", 0, type_key=""), "must not be empty"),
                          (lambda: DataSymbol("d", -1), "outside the range"),
                          (lambda: DataSymbol("d", 0, local="no"), "must be a bool")):
        with pytest.raises(ExportError, match=message):
            call()


def test_model():
    model = sample_model()
    assert model.pointer_size == 8 and sample_model(0x14C).pointer_size == 4
    assert model.type("int").size == 4 and model.type(None) is None and model.type("nope") is None
    assert model.section_of(0x1000) == (1, 0) and model.section_of(0x2010) == (2, 0x10)
    assert model.section_of(0x1800) is None and model.section_of(0) is None
    duplicate = TypeInfo("int", K.SIGNED, 4, "int")
    assert len(PdbModel(GUID, 1, 0x8664, SECTIONS, types=(duplicate, duplicate)).types) == 1
    with pytest.raises(ExportError, match="conflicting definitions"):
        type_map([duplicate, TypeInfo("int", K.SIGNED, 8, "int")])
    for kwargs, message in (({"guid": "x"}, "uuid.UUID"), ({"age": -1}, "outside the range"),
                            ({"machine": 0x1234}, "unsupported machine"), ({"signature": 1 << 32}, "outside"),
                            ({"module_name": ""}, "must not be empty"), ({"sections": [1]}, "not a Section"),
                            ({"functions": (1,)}, "not a Function"), ({"data": "x"}, "must be a tuple"),
                            ({"types": (1,)}, "not a TypeInfo")):
        fields = {"guid": uuid.UUID(int=1), "age": 1, "machine": 0x8664, "sections": (), **kwargs}
        with pytest.raises(ExportError, match=message):
            PdbModel(**fields)


def test_symbol_limit(monkeypatch):
    from pdb_export.core import models

    monkeypatch.setattr(models, "MAX_SYMBOLS", 2)
    with pytest.raises(ExportError, match="more than 2 symbols"):
        PdbModel(GUID, 1, 0x8664, (), (Function("a", 0), Function("b", 1)), (DataSymbol("c", 2),))
