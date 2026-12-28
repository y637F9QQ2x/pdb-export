"""Assemble a complete PDB (MSF 7.0) from a :class:`~.models.PdbModel`.

Streams written (by number): 0 empty (the old directory), 1 the PDB info
stream, 2 the type stream (TPI), 3 the DBI stream, 4 the empty ID stream
(IPI), 5 ``/names``, 6 the module's symbols, 7 the global symbol hash, 8 the
public symbol hash and address map, 9 the symbol records, 10 the copy of the
image's section headers and, when there are type records, 11 the type hash
stream.  The GUID and age come from the model (the image's ``RSDS`` record);
the DBI stream repeats the age, as debuggers compare both.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import codeview as cv
from .dbi import DbiModule, build_dbi_stream
from .errors import ExportError
from .gsi import build_hash_table, build_publics_stream
from .info import build_info_stream, build_string_table
from .models import ExportLevel, PdbModel
from .msf import build_msf
from .symbols import (
    ProcInput,
    SymbolRecord,
    build_module_symbols,
    data_record,
    machine_cpu,
    procref_record,
    public_record,
    udt_record,
)
from .tpi import LoweringStats, TypeTable, lower_types

__all__ = [
    "STREAM_DBI",
    "STREAM_GLOBALS",
    "STREAM_INFO",
    "STREAM_IPI",
    "STREAM_MODULE",
    "STREAM_NAMES",
    "STREAM_PUBLICS",
    "STREAM_SECTION_HEADERS",
    "STREAM_SYMBOLS",
    "STREAM_TPI",
    "STREAM_TPI_HASH",
    "DEBUGGER_NAME_LIMIT",
    "PROGRESS_EVERY",
    "WriteResult",
    "WriteStats",
    "write_pdb",
]

STREAM_INFO = 1
STREAM_TPI = 2
STREAM_DBI = 3
STREAM_IPI = 4
STREAM_NAMES = 5
STREAM_MODULE = 6
STREAM_GLOBALS = 7
STREAM_PUBLICS = 8
STREAM_SYMBOLS = 9
STREAM_SECTION_HEADERS = 10
STREAM_TPI_HASH = 11
#: Largest symbol record stream (its offsets are 32-bit).
MAX_SYMBOL_BYTES = 0xFFFFFFFF
#: Longest symbol name (in UTF-16 code units) that debuggers built on dbghelp are sure to show whole: dbghelp's
#: ``MAX_SYM_NAME``.  Longer names are written up to the record limit but counted (``names_long``).
DEBUGGER_NAME_LIMIT = 2000
#: Items handled between two calls of the ``progress`` callback inside one phase of the writer.
PROGRESS_EVERY = cv.PROGRESS_EVERY


@dataclass(frozen=True)
class WriteStats:
    """What a PDB holds and what could not be written exactly."""

    publics: int = 0
    procedures: int = 0
    data_symbols: int = 0
    type_records: int = 0
    typedefs: int = 0
    #: Functions and variables outside every section (no section and offset to give them): left out.
    outside_sections: int = 0
    #: Names longer than a record can hold, cut.
    names_cut: int = 0
    #: Type references to keys the model does not define (written as "no type").
    unresolved_types: int = 0
    #: Types nested too deeply, in a cycle of typedefs, of an unsupported size, or bit-fields their type cannot hold.
    types_not_described: int = 0
    #: Distinct symbol names longer than :data:`DEBUGGER_NAME_LIMIT`, which dbghelp may show shortened.
    names_long: int = 0

    def incomplete(self) -> dict[str, int]:
        """The non-zero counts of things written incompletely or left out."""
        values = {"outside_sections": self.outside_sections, "names_cut": self.names_cut,
                  "unresolved_types": self.unresolved_types, "types_not_described": self.types_not_described,
                  "names_long": self.names_long}
        return {key: value for key, value in values.items() if value}


@dataclass(frozen=True)
class WriteResult:
    """The PDB's bytes and its statistics."""

    data: bytes
    stats: WriteStats


def _check_level(level: object) -> ExportLevel:
    if isinstance(level, ExportLevel):
        return level
    if isinstance(level, str):
        try:
            return ExportLevel(level)
        except ValueError:
            pass
    raise ExportError(f"unknown export level {level!r}")


def _parameters(names: tuple[str, ...], types: list[int]) -> list[tuple[str, int]]:
    """``(name, type index)`` of each parameter; parameters without a name are called ``arg1``, ``arg2``..."""
    return [(names[position] if position < len(names) else f"arg{position + 1}", index)
            for position, index in enumerate(types)]


def _utf16_length(name: str) -> int:
    """Length of ``name`` in UTF-16 code units (what dbghelp's wide-character name buffers count)."""
    return len(name) + sum(1 for char in name if ord(char) > 0xFFFF)


def write_pdb(model: PdbModel, level: ExportLevel | str = ExportLevel.TYPES, *,
              progress: Callable[[str], None] | None = None) -> WriteResult:
    """Write ``model`` as a PDB at ``level`` (see :class:`~.models.ExportLevel`).

    ``progress`` (optional) is called with a short status text at the start
    of every phase and every :data:`PROGRESS_EVERY` items inside the long
    ones; an exception it raises (a cancellation) stops the write and
    propagates.
    """
    if not isinstance(model, PdbModel):
        raise ExportError("model must be a PdbModel")
    level = _check_level(level)

    def step(text: str, index: int = 0) -> None:
        if progress is not None and index % PROGRESS_EVERY == 0:
            progress(text)

    long_names: set[str] = set()

    def note_name(name: str) -> None:
        if len(name) * 2 > DEBUGGER_NAME_LIMIT and _utf16_length(name) > DEBUGGER_NAME_LIMIT:
            long_names.add(name)
    symbols = level is not ExportLevel.PUBLICS
    table = TypeTable()
    type_stats = LoweringStats()
    function_types: dict[str, int] = {}
    function_params: dict[str, list[int]] = {}
    data_types: dict[str, int] = {}
    udts: list[tuple[str, int]] = []
    if symbols:
        step("describing the types")
        lowered = lower_types(model, table, define=level is ExportLevel.TYPES, progress=progress)
        function_types, function_params = lowered.function_types, lowered.function_params
        data_types, udts, type_stats = lowered.data_types, lowered.udts, lowered.stats
    names_cut = type_stats.names_cut
    outside = 0
    publics: list[SymbolRecord] = []
    public_keys: set[tuple[bytes, int, int]] = set()

    def add_public(name: str, segment: int, offset: int, function: bool) -> None:
        nonlocal names_cut
        note_name(name)
        record, cut = public_record(name, segment, offset, function=function)
        names_cut += cut
        key = (record.name, segment, offset)
        if key not in public_keys:
            public_keys.add(key)
            publics.append(record)

    procedures: list[ProcInput] = []
    for index, function in enumerate(model.functions):
        step("writing the function records", index)
        location = model.section_of(function.rva)
        if location is None:
            outside += 1
            continue
        segment, offset = location
        add_public(function.public, segment, offset, True)
        if symbols:
            section = model.sections[segment - 1]
            length = min(function.size, section.end - function.rva)
            type_index = cv.T_NOTYPE
            params: tuple[tuple[str, int], ...] = ()
            if function.type_key is not None:
                type_index = function_types.get(function.type_key, cv.T_NOTYPE)
                params = tuple(_parameters(function.param_names, function_params.get(function.type_key, [])))
            note_name(function.name)
            for parameter_name, _ in params:
                note_name(parameter_name)
            procedures.append(ProcInput(function.name, segment, offset, length, type_index, function.local,
                                        function.noreturn, params))
    data_records: list[SymbolRecord] = []
    for index, symbol in enumerate(model.data):
        step("writing the variable records", index)
        location = model.section_of(symbol.rva)
        if location is None:
            outside += 1
            continue
        segment, offset = location
        add_public(symbol.public, segment, offset, False)
        if symbols and symbol.type_key is not None:
            note_name(symbol.name)
            record, cut = data_record(symbol.name, data_types.get(symbol.type_key, cv.T_NOTYPE), segment, offset,
                                      local=symbol.local)
            names_cut += cut
            data_records.append(record)
    step("building the module symbols")
    procedures.sort(key=lambda item: (item.segment, item.offset, item.name))
    module_symbols, procedure_offsets, cut_count = build_module_symbols(procedures, model.module_name,
                                                                        machine_cpu(model.machine), progress=progress)
    names_cut += cut_count
    module_stream = cv.CV_SIGNATURE_C13.to_bytes(4, "little") + module_symbols + (0).to_bytes(4, "little")
    globals_records: list[SymbolRecord] = []
    step("building the global symbols")
    for index, (procedure, offset) in enumerate(zip(procedures, procedure_offsets)):
        step("building the global symbols", index)
        record, cut = procref_record(procedure.name, 0, offset, local=procedure.local)
        names_cut += cut
        globals_records.append(record)
    globals_records += data_records
    for name, index in udts:
        note_name(name)
        record, cut = udt_record(name, index)
        names_cut += cut
        globals_records.append(record)
    step("building the symbol records")
    publics.sort(key=lambda record: (record.name, record.segment, record.offset))
    symbol_stream = bytearray()
    public_entries = []
    for index, record in enumerate(publics):
        step("building the symbol records", index)
        public_entries.append((record, len(symbol_stream)))
        symbol_stream += record.data
    global_entries = []
    for index, record in enumerate(globals_records):
        step("building the symbol records", index)
        global_entries.append((record.name, len(symbol_stream)))
        symbol_stream += record.data
    if len(symbol_stream) > MAX_SYMBOL_BYTES:
        raise ExportError("the symbol records exceed 4 GiB")
    step("building the symbol hash tables")
    tpi_hash = STREAM_TPI_HASH if len(table) else None
    names_stream, _ = build_string_table(())
    section_headers = b"".join(section.header_bytes() for section in model.sections)
    dbi = build_dbi_stream(
        age=model.age, machine=model.machine, sections=model.sections,
        module=DbiModule(model.module_name, model.module_name, STREAM_MODULE, 4 + len(module_symbols)),
        globals_stream=STREAM_GLOBALS, publics_stream=STREAM_PUBLICS, symbols_stream=STREAM_SYMBOLS,
        section_headers_stream=STREAM_SECTION_HEADERS)
    streams = [
        b"",
        build_info_stream(model.guid, model.age, model.signature, [("/names", STREAM_NAMES)]),
        table.stream(tpi_hash),
        dbi,
        TypeTable().stream(None),
        names_stream,
        module_stream,
        build_hash_table(global_entries, progress=progress),
        build_publics_stream(public_entries, progress=progress),
        bytes(symbol_stream),
        section_headers,
    ]
    if tpi_hash is not None:
        step("building the type hash stream")
        streams.append(table.hash_stream())
    stats = WriteStats(
        publics=len(publics), procedures=len(procedures), data_symbols=len(data_records),
        type_records=len(table), typedefs=len(udts), outside_sections=outside, names_cut=names_cut,
        unresolved_types=type_stats.unresolved,
        types_not_described=type_stats.too_deep + type_stats.cycles + type_stats.unsupported,
        names_long=len(long_names))
    step("laying out the file")
    return WriteResult(build_msf(streams, progress=progress), stats)
