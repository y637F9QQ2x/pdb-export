"""CodeView symbol records: the module's procedures, the global symbols and the public symbols.

A PDB keeps a function's ``S_GPROC32`` record (with its ``S_END``) in the
symbol stream of the module that defined it, and an ``S_PROCREF`` pointing
there among the global symbols; global variables (``S_GDATA32``) and typedef
names (``S_UDT``) are global symbols themselves.  Public symbols
(``S_PUB32``) name every function and variable with its section and offset,
the way the linker saw it.  Global and public records share the symbol record
stream; the global (GSI) and public (PSI) hash streams index them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import codeview as cv

__all__ = [
    "MAX_SYMBOL_NAME",
    "ProcInput",
    "SymbolRecord",
    "build_module_symbols",
    "data_record",
    "procref_record",
    "public_record",
    "udt_record",
]

#: Longest name written into a symbol record (dbghelp's own limit is 2000 characters).
MAX_SYMBOL_NAME = 4000


@dataclass(frozen=True, slots=True)
class SymbolRecord:
    """A serialized symbol record with the name a hash table files it under."""

    data: bytes
    name: bytes
    #: Section and offset, for public symbols (the address map sorts by them).
    segment: int = 0
    offset: int = 0


def _name(text: str) -> tuple[bytes, bool]:
    return cv.encode_name(text, MAX_SYMBOL_NAME)


def public_record(name: str, segment: int, offset: int, *, function: bool) -> tuple[SymbolRecord, bool]:
    """``S_PUB32`` (flags, offset, section, name); also whether the name was cut."""
    encoded, cut = _name(name)
    flags = cv.PUBLIC_FUNCTION if function else 0
    payload = flags.to_bytes(4, "little") + offset.to_bytes(4, "little") + segment.to_bytes(2, "little") + encoded
    return SymbolRecord(cv.frame_symbol(cv.S_PUB32, payload), encoded[:-1], segment, offset), cut


def data_record(name: str, type_index: int, segment: int, offset: int, *, local: bool) -> tuple[SymbolRecord, bool]:
    """``S_GDATA32`` or ``S_LDATA32`` (type, offset, section, name)."""
    encoded, cut = _name(name)
    payload = (type_index.to_bytes(4, "little") + offset.to_bytes(4, "little") + segment.to_bytes(2, "little")
               + encoded)
    kind = cv.S_LDATA32 if local else cv.S_GDATA32
    return SymbolRecord(cv.frame_symbol(kind, payload), encoded[:-1], segment, offset), cut


def procref_record(name: str, module_index: int, symbol_offset: int, *, local: bool) -> tuple[SymbolRecord, bool]:
    """``S_PROCREF`` or ``S_LPROCREF``: where in which module's stream the procedure record is.

    The module number is one-based, as MSVC writes it.
    """
    encoded, cut = _name(name)
    payload = (bytes(4) + symbol_offset.to_bytes(4, "little") + (module_index + 1).to_bytes(2, "little")
               + encoded)
    kind = cv.S_LPROCREF if local else cv.S_PROCREF
    return SymbolRecord(cv.frame_symbol(kind, payload), encoded[:-1]), cut


def udt_record(name: str, type_index: int) -> tuple[SymbolRecord, bool]:
    """``S_UDT``: a name for a type."""
    encoded, cut = _name(name)
    return SymbolRecord(cv.frame_symbol(cv.S_UDT, type_index.to_bytes(4, "little") + encoded), encoded[:-1]), cut


#: ``S_LOCAL`` flags of a parameter whose location is not described (``fIsParam`` and ``fIsOptimizedOut``).
PARAM_WITHOUT_LOCATION = 0x0001 | 0x0100


@dataclass(frozen=True, slots=True)
class ProcInput:
    """A procedure for the module stream; ``params`` are ``(name, type index)`` pairs."""

    name: str
    segment: int
    offset: int
    length: int
    type_index: int
    local: bool = False
    noreturn: bool = False
    params: tuple[tuple[str, int], ...] = ()


def build_module_symbols(procedures: list[ProcInput], object_name: str, machine: int, *,
                         progress: Callable[[str], None] | None = None) -> tuple[bytes, list[int], int]:
    """The module's symbol records (after the 4-byte signature).

    Returns the records, the stream offset of each procedure's record (what
    ``S_PROCREF`` points at) and the number of names that were cut.
    ``progress`` (optional) is called every :data:`~.codeview.PROGRESS_EVERY`
    procedures and may raise to stop.
    """
    cut_names = 0
    encoded, cut = _name(object_name)
    cut_names += cut
    parts = [cv.frame_symbol(cv.S_OBJNAME, bytes(4) + encoded)]
    compile_payload = (cv.CV_CFL_CXX.to_bytes(4, "little") + machine.to_bytes(2, "little") + bytes(16)
                       + b"PDB Export\x00")
    parts.append(cv.frame_symbol(cv.S_COMPILE3, compile_payload))
    offset = 4 + sum(len(part) for part in parts)  # the stream starts with the signature
    offsets = []
    for index, procedure in enumerate(procedures):
        if progress is not None and index % cv.PROGRESS_EVERY == 0:
            progress("building the module symbols")
        encoded, cut = _name(procedure.name)
        cut_names += cut
        # Parameters: S_LOCAL records without a location ("optimized out"), as LLVM writes parameters whose
        # location it does not know; debuggers then show the prototype with the parameter names.
        params = []
        for parameter_name, parameter_type in procedure.params:
            parameter_encoded, cut = _name(parameter_name)
            cut_names += cut
            params.append(cv.frame_symbol(cv.S_LOCAL, parameter_type.to_bytes(4, "little")
                                          + PARAM_WITHOUT_LOCATION.to_bytes(2, "little") + parameter_encoded))
        # Fixed part: parent, end, next, length, debug start, debug end, type, offset, section, flags.
        record_length = 2 + 2 + 4 * 8 + 2 + 1 + len(encoded)
        record_length += -record_length % 4
        end_offset = offset + record_length + sum(len(parameter) for parameter in params)
        flags = cv.PROC_NEVER_RETURNS if procedure.noreturn else 0
        payload = (bytes(4) + end_offset.to_bytes(4, "little") + bytes(4) + procedure.length.to_bytes(4, "little")
                   + bytes(8) + procedure.type_index.to_bytes(4, "little") + procedure.offset.to_bytes(4, "little")
                   + procedure.segment.to_bytes(2, "little") + bytes((flags,)) + encoded)
        record = cv.frame_symbol(cv.S_LPROC32 if procedure.local else cv.S_GPROC32, payload)
        parts.append(record)
        offsets.append(offset)
        offset += len(record)
        for parameter in params:
            parts.append(parameter)
            offset += len(parameter)
        parts.append(cv.frame_symbol(cv.S_END, b""))
        offset += len(parts[-1])
    return b"".join(parts), offsets, cut_names


def machine_cpu(machine: int) -> int:
    """The ``CV_CPU_TYPE_e`` of an ``IMAGE_FILE_MACHINE_*`` value."""
    return {0x014C: cv.CV_CPU_INTEL_80386, 0x8664: cv.CV_CPU_X64, 0xAA64: cv.CV_CPU_ARM64,
            0xA641: cv.CV_CPU_ARM64, 0x01C4: cv.CV_CPU_ARMNT}.get(machine, cv.CV_CPU_X64)
