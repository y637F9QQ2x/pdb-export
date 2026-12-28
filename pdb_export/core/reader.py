"""A bounds-checked reader for PDB files: the MSF container and the streams PDB Export writes.

:func:`read_pdb` parses the info stream (GUID, age, named streams), the
``/names`` string table, the type stream (TPI) and its hash stream, the DBI
stream (modules, section contributions, section map, optional debug header),
the module symbol streams, the symbol records and the global and public hash
streams, and checks that the hash tables are consistent with the records
they index.  :class:`PdbFile` then answers the questions a debugger asks:
which functions, variables and public symbols are where, and what the types
look like.  The test suite uses it to re-read every PDB the writer produces.

Every read is bounds-checked; malformed input raises
:class:`~.errors.ParseError` and nothing else.  The file may be any PDB, so
nothing it says is trusted to keep the work small: one :class:`ReadBudget`
per file, sized from the file's length and capped by an absolute ceiling,
pays for the parse and for every query of the :class:`PdbFile`.  Whatever
the file's counts, offsets, shared streams and type graphs say, the total
work, output and memory therefore grow at most linearly with its size and
never past the ceiling; a query the budget cuts short returns a bounded,
well-formed partial result and says so (:attr:`ReadBudget.cuts`).
"""

from __future__ import annotations

import bisect
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

from . import codeview as cv
from .byte_reader import ByteReader
from .errors import ParseError, guard_parser
from .gsi import (
    BITMAP_WORDS,
    GSI_HASH_SIGNATURE,
    GSI_HASH_VERSION,
    HR_OFFSET_CALC_SIZE,
    IPHR_HASH,
    PSI_HEADER_SIZE,
    gsi_compare,
)
from .hashing import hash_v1, hash_v2
from .info import INFO_HEADER_SIZE, STRING_TABLE_SIGNATURE, named_stream_bucket
from .msf import MsfFile, read_msf

__all__ = [
    "MAX_TYPE_TEXT_DEPTH",
    "DbiData",
    "Member",
    "ModuleData",
    "PdbFile",
    "PdbInfo",
    "PublicSymbol",
    "ReadBudget",
    "SectionHeader",
    "SymbolEntry",
    "TypeRecord",
    "TypeStream",
    "read_pdb",
]

#: What one file's parse and every query of it may use together (:class:`ReadBudget`), for each kind of work:
#: a fixed allowance plus an amount per byte of the file, never more than an absolute ceiling.  Steps count
#: the records, hash entries, list links and type nodes visited; characters the name bytes hashed or compared
#: and the type text produced; records the records, field-list members and argument types parsed and the rows
#: and members the queries return.  The parse pays as it goes, each record before (or, for the members and
#: arguments of a type record, right after) it is decoded, so it stops within one record of the ceiling.  The
#: rates are ten times and more what real PDBs need: parsing Microsoft's and LLVM's PDBs of up to 33 MB and
#: asking every query of them (every type's text and layout included) took at most 0.12 steps, 0.67 characters
#: and 0.04 records per byte.  The ceilings are reached by files of 32 MB (steps and characters) and 64 MB
#: (records); at the rates real PDBs need, they leave room for files of about 400 MB.
BUDGET_STEPS = 1 << 18
BUDGET_STEPS_PER_BYTE = 2
BUDGET_STEPS_CEILING = 1 << 26
BUDGET_CHARS = 1 << 20
BUDGET_CHARS_PER_BYTE = 8
BUDGET_CHARS_CEILING = 1 << 28
BUDGET_RECORDS = 1 << 14
BUDGET_RECORDS_PER_BYTE = 0.5
BUDGET_RECORDS_CEILING = 1 << 25
#: Deepest type nesting :meth:`PdbFile.type_text` follows.
MAX_TYPE_TEXT_DEPTH = 32
#: Most type indices one rendering of a type visits (:meth:`PdbFile.type_text`).
MAX_TYPE_TEXT_STEPS = 4096
#: Most characters of type names one rendering of a type copies.
MAX_TYPE_TEXT_NAMES = 1 << 16
#: The share of the file's budget all renderings of its types may use together, however many queries ask for
#: them: a fixed allowance plus a little per type record, never more than half of the budget's allowance (and
#: never more than it has left), so type text cannot use up what the other queries need.
TEXT_STEPS = 1 << 20
TEXT_STEPS_PER_RECORD = 64
TEXT_CHARS = 1 << 24
TEXT_CHARS_PER_RECORD = 1024
#: Most characters other than names one step of a rendering adds (the longest: an array's 128-bit length).
TEXT_CHARS_PER_STEP = 64
#: The most text one rendering of a type can produce: its names, and the other characters of its steps
#: (including the few past its limit that open levels take while they return "...").  Type text is paid for
#: once it is made, so it is the one thing that can run past the file's budget: once, by at most this much.
MAX_TYPE_TEXT_CHARS = MAX_TYPE_TEXT_NAMES + TEXT_CHARS_PER_STEP * (MAX_TYPE_TEXT_STEPS + MAX_TYPE_TEXT_DEPTH + 2)
#: Longest name in a string table or the named stream map.
MAX_TABLE_STRING = 4096
#: Most entries accepted in the named stream map.
MAX_NAMED_STREAMS = 4096
_NO_STREAM = 0xFFFF
_PROC_KINDS = frozenset({cv.S_GPROC32, cv.S_LPROC32, cv.S_GPROC32_ID, cv.S_LPROC32_ID})
_DATA_KINDS = frozenset({cv.S_GDATA32, cv.S_LDATA32, cv.S_GTHREAD32, cv.S_LTHREAD32})
_REF_KINDS = frozenset({cv.S_PROCREF, cv.S_LPROCREF, cv.S_DATAREF})
#: ``S_LOCAL`` flag of a parameter (``CV_LVAR_ATTR.fIsParam``).
LOCAL_IS_PARAM = 0x0001
_Q = TypeVar("_Q", bound=Callable[..., Any])


# -- the budget ---------------------------------------------------------------------------------------------


class ReadBudget:
    """The work one PDB's parse and every later query of it may do together, and what it cut short.

    :func:`read_pdb` gives each file one budget.  For each kind of work
    (``"steps"``, ``"chars"`` and ``"records"``, see :data:`BUDGET_STEPS`)
    ``allowance`` is a fixed amount plus an amount per byte of the file,
    never more than an absolute ceiling, and ``used`` is what was paid so
    far.  Everything that follows what the file says (counts, offsets, chains,
    shared streams and type graphs) pays before it does the work, so the
    total stays linear in the file's size and below the ceilings however the
    file is made.  The parse raises :class:`ParseError` when the budget cannot
    pay; a query stops instead, returns a bounded, well-formed partial result
    and adds its name to ``cuts``.  Type text is the one exception to paying
    exactly: a rendering pays for its limits before it runs and settles once
    it is made, so ``used`` can pass the allowance once, by what one rendering
    makes past its limits (at most :data:`MAX_TYPE_TEXT_CHARS` characters and
    :data:`MAX_TYPE_TEXT_DEPTH` plus 2 steps).

    While a rendering's limits are paid in advance (``advanced``), what they
    hold is not left for the queries it asks on the way (an array element's
    size), so such a query can be cut short although the budget will have
    enough once the rendering settles.  ``provisional`` counts those cuts: a
    result computed while one happened is returned but not kept, and the
    next query computes it again from what is left then (:meth:`PdbFile._keep`).
    """

    KINDS = ("steps", "chars", "records")
    __slots__ = ("allowance", "used", "cuts", "advanced", "provisional")

    def __init__(self, size: int) -> None:
        size = max(size, 0)
        self.allowance = {
            "steps": int(min(BUDGET_STEPS + BUDGET_STEPS_PER_BYTE * size, BUDGET_STEPS_CEILING)),
            "chars": int(min(BUDGET_CHARS + BUDGET_CHARS_PER_BYTE * size, BUDGET_CHARS_CEILING)),
            "records": int(min(BUDGET_RECORDS + BUDGET_RECORDS_PER_BYTE * size, BUDGET_RECORDS_CEILING)),
        }
        self.used = dict.fromkeys(self.KINDS, 0)
        self.cuts: list[str] = []
        self.advanced = 0
        self.provisional = 0

    def __repr__(self) -> str:
        return f"ReadBudget(allowance={self.allowance}, used={self.used}, cuts={self.cuts})"

    def left(self, kind: str) -> int:
        """What is left of one kind of work (below 0 only after type text ran past it)."""
        return self.allowance[kind] - self.used[kind]

    @property
    def exhausted(self) -> bool:
        """Whether some kind of work is used up."""
        return any(self.left(kind) <= 0 for kind in self.KINDS)

    def require(self, kind: str, amount: int, what: str) -> None:
        """Pay for parsing ``what``; :class:`ParseError` when the budget cannot."""
        if amount > self.left(kind):
            raise ParseError(f"{what} exceed the safety budget for this file ({kind})")
        self.used[kind] += amount

    def take(self, *, steps: int = 0, chars: int = 0, records: int = 0) -> bool:
        """Pay for a query's next piece of work in full and return ``True``, or pay nothing and return ``False``."""
        if steps > self.left("steps") or chars > self.left("chars") or records > self.left("records"):
            return False
        self.used["steps"] += steps
        self.used["chars"] += chars
        self.used["records"] += records
        return True

    def grant(self, kind: str, wanted: int) -> int:
        """Pay for as much of ``wanted`` as is left and return that amount (``wanted`` when it all fits)."""
        granted = max(0, min(wanted, self.left(kind)))
        self.used[kind] += granted
        return granted

    def spend(self, kind: str, amount: int) -> None:
        """Pay for type text: its limits before a rendering, then the difference (which may be a refund) after it."""
        self.used[kind] += amount

    def cut(self, what: str) -> None:
        """Note that the query ``what`` returned less than the file holds because the budget ran out."""
        if self.advanced:
            self.provisional += 1  # perhaps only for now: see the class documentation
        if what not in self.cuts:
            self.cuts.append(what)


def _query(method: _Q) -> _Q:
    """Mark a :class:`PdbFile` query whose work follows what the file says.

    Such a query pays for that work from the file's :class:`ReadBudget` before
    doing it and keeps what it computed, so asking again costs nothing more;
    anything unexpected it raises becomes a :class:`ParseError` flagged
    ``internal``.  The test suite checks that every public query of the
    reader either carries this mark or does a fixed, small amount of work.
    """
    guarded = guard_parser(method)
    guarded.pays_from_budget = True  # type: ignore[attr-defined]
    return guarded


# -- results ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PdbInfo:
    """The info stream: format version, time stamp, age, GUID, named streams and feature codes."""

    version: int
    signature: int
    age: int
    guid: uuid.UUID
    named_streams: dict[str, int]
    features: tuple[int, ...]


@dataclass(frozen=True)
class Member:
    """A decoded field-list entry (member, enumerator, base class, method...)."""

    kind: int
    name: str | None = None
    type_index: int = 0
    offset: int | None = None
    value: int | None = None


@dataclass(frozen=True)
class TypeRecord:
    """One type record: its index, kind, payload and the decoded fields (``None`` when it could not be decoded)."""

    index: int
    kind: int
    payload: bytes
    fields: dict[str, Any] | None


@dataclass(frozen=True)
class TypeStream:
    """A TPI or IPI stream: header fields, records and (when present) the hash values."""

    version: int
    index_begin: int
    index_end: int
    hash_stream: int | None
    num_hash_buckets: int
    records: tuple[TypeRecord, ...]
    hash_values: tuple[int, ...] = ()
    index_offsets: tuple[tuple[int, int], ...] = ()

    def record(self, index: int) -> TypeRecord | None:
        position = index - self.index_begin
        return self.records[position] if 0 <= position < len(self.records) else None


@dataclass(frozen=True)
class SymbolEntry:
    """One symbol record: stream offset, kind, payload and decoded fields (``None`` when unknown)."""

    offset: int
    kind: int
    payload: bytes
    fields: dict[str, Any] | None

    @property
    def name(self) -> str | None:
        return None if self.fields is None else self.fields.get("name")


@dataclass(frozen=True)
class ModuleData:
    """A module record of the DBI stream and its symbols."""

    name: str
    object_name: str
    stream: int
    symbol_bytes: int
    c11_bytes: int
    c13_bytes: int
    section: int
    symbols: tuple[SymbolEntry, ...] = ()


@dataclass(frozen=True)
class SectionContribution:
    section: int
    offset: int
    size: int
    characteristics: int
    module: int


@dataclass(frozen=True)
class DbiData:
    """The DBI stream's header fields and substreams."""

    version: int
    age: int
    globals_stream: int
    publics_stream: int
    symbols_stream: int
    build_number: int
    machine: int
    flags: int
    modules: tuple[ModuleData, ...]
    contributions: tuple[SectionContribution, ...]
    section_map: tuple[tuple[int, int, int, int], ...]
    debug_streams: tuple[int, ...]


@dataclass(frozen=True)
class SectionHeader:
    """A PE section header from the section header stream."""

    name: str
    virtual_size: int
    virtual_address: int
    characteristics: int
    raw: bytes


@dataclass(frozen=True)
class PublicSymbol:
    name: str
    segment: int
    offset: int
    flags: int
    rva: int | None

    @property
    def is_function(self) -> bool:
        return bool(self.flags & (cv.PUBLIC_FUNCTION | cv.PUBLIC_CODE))


@dataclass(frozen=True)
class PdbFile:
    """A parsed PDB.

    Every query whose work follows what the file says pays from
    :attr:`budget` (the one :class:`ReadBudget` the parse paid from too) and
    keeps its answer, so asking again is free; ``budget.cuts`` names the
    queries the budget cut short.  :meth:`rva` and :meth:`type_record` do a
    fixed amount of work and need no budget.
    """

    msf: MsfFile
    info: PdbInfo
    names: dict[int, str] | None
    tpi: TypeStream
    ipi: TypeStream
    dbi: DbiData
    section_headers: tuple[SectionHeader, ...]
    symbol_records: tuple[SymbolEntry, ...]
    publics: tuple[PublicSymbol, ...]
    globals: tuple[SymbolEntry, ...]
    public_address_map: tuple[int, ...]
    _by_offset: dict[int, SymbolEntry] = field(default_factory=dict, repr=False, compare=False)
    _cache: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    budget: ReadBudget = field(default=None, repr=False, compare=False)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.budget is None:  # built by hand: a budget for the container's size
            object.__setattr__(self, "budget", ReadBudget(self.msf.num_blocks * self.msf.block_size))

    def _memo(self, key: str, compute: Callable[[], Any]) -> Any:
        """``compute()``, computed (and paid for) once (see :meth:`_keep`)."""
        return self._keep(self._cache, key, compute)

    def _keep(self, store: dict[Any, Any], key: Any, compute: Callable[[], Any]) -> Any:
        """``store[key]``, or ``compute()``, kept in ``store`` unless a provisional cut touched it.

        Every query that keeps what it computed keeps it here.  A result the
        budget cut short is kept like any other (the budget does not grow
        back, so computing it again would give no more), except when the cut
        was provisional (:class:`ReadBudget`): then it is returned but not
        kept, and so is every result computed from it.
        """
        known = store.get(key)
        if known is None:
            provisional = self.budget.provisional
            known = compute()
            if self.budget.provisional == provisional:
                store[key] = known
        return known

    # -- addresses ---------------------------------------------------------------------------------

    def rva(self, segment: int, offset: int) -> int | None:
        """RVA of ``segment:offset`` through the section header copy (``None`` when the section is unknown)."""
        if 1 <= segment <= len(self.section_headers):
            return self.section_headers[segment - 1].virtual_address + offset
        return None

    # -- symbols -----------------------------------------------------------------------------------

    @_query
    def procedures(self) -> list[tuple[SymbolEntry, int, tuple[SymbolEntry, ...]]]:
        """Every module procedure record with its module index and the records inside its scope.

        A scope holds the records before the procedure's ``end`` offset, but
        never runs into the next procedure record (procedures do not nest):
        a corrupt ``end`` cannot make scopes overlap.  Module records that
        share one symbol stream (a linker never writes that) list its
        procedures once, under the first of them: each stream's records are
        walked once, so the work and the records returned stay linear in the
        size of the file, however many module records name the stream.
        """
        return list(self._memo("procedures", self._procedures))

    def _procedures(self) -> tuple[tuple[SymbolEntry, int, tuple[SymbolEntry, ...]], ...]:
        result = []
        budget = self.budget
        walked: set[int] = set()  # the symbol tuples already walked (modules sharing a stream share one)
        for module_index, module in enumerate(self.dbi.modules):
            if not module.symbols or id(module.symbols) in walked:
                continue
            walked.add(id(module.symbols))
            symbols = module.symbols[:budget.grant("steps", len(module.symbols))]
            starts = [position for position, entry in enumerate(symbols) if entry.kind in _PROC_KINDS]
            kept = budget.grant("records", len(starts))
            if len(symbols) < len(module.symbols) or kept < len(starts):
                budget.cut("procedures")
            offsets = [entry.offset for entry in symbols]
            for number, position in enumerate(starts[:kept]):
                entry = symbols[position]
                if entry.fields is None:
                    continue
                limit = starts[number + 1] if number + 1 < len(starts) else len(symbols)
                stop = bisect.bisect_left(offsets, entry.fields["end"], position + 1, limit)
                result.append((entry, module_index, symbols[position + 1:stop]))
        return tuple(result)

    @_query
    def functions(self) -> list[dict[str, Any]]:
        """``{name, rva, length, type, params}`` of every procedure, sorted by RVA.

        ``params`` are the names of the parameter records (``S_LOCAL`` with
        the parameter flag) in the procedure's scope.
        """
        return [dict(row, params=list(row["params"])) for row in self._memo("functions", self._functions)]

    def _functions(self) -> tuple[dict[str, Any], ...]:
        result = []
        budget = self.budget
        for entry, _module, scope in self._memo("procedures", self._procedures):
            fields = entry.fields
            assert fields is not None
            if not budget.take(steps=len(scope) + 1, records=1):
                budget.cut("functions")
                break
            parameters = [item for item in scope if item.kind == cv.S_LOCAL and item.fields is not None
                          and item.fields["flags"] & LOCAL_IS_PARAM]
            if not budget.take(records=len(parameters)):
                budget.cut("functions")
                break
            params = [(item.name, self.type_text(item.fields["type"])) for item in parameters]
            result.append({"name": fields["name"], "rva": self.rva(fields["segment"], fields["offset"]),
                           "length": fields["length"], "type": self.type_text(fields["type"]),
                           "type_index": fields["type"], "params": params, "flags": fields["flags"],
                           "local": entry.kind in (cv.S_LPROC32, cv.S_LPROC32_ID)})
        return tuple(sorted(result, key=lambda item: (item["rva"] is None, item["rva"] or 0, item["name"])))

    @_query
    def data(self) -> list[dict[str, Any]]:
        """``{name, rva, type}`` of every global or static variable record, sorted by RVA."""
        return [dict(row) for row in self._memo("data", self._data)]

    def _data(self) -> tuple[dict[str, Any], ...]:
        result = []
        for entry in self._walk_globals("data"):
            if entry.kind in _DATA_KINDS and entry.fields is not None:
                if not self.budget.take(records=1):
                    self.budget.cut("data")
                    break
                fields = entry.fields
                result.append({"name": fields["name"], "rva": self.rva(fields["segment"], fields["offset"]),
                               "type": self.type_text(fields["type"]), "type_index": fields["type"],
                               "local": entry.kind in (cv.S_LDATA32, cv.S_LTHREAD32)})
        return tuple(sorted(result, key=lambda item: (item["rva"] is None, item["rva"] or 0, item["name"])))

    @_query
    def typedefs(self) -> dict[str, int]:
        """``{name: type index}`` of the global ``S_UDT`` records."""
        return dict(self._memo("typedefs", self._typedefs))

    def _typedefs(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for entry in self._walk_globals("typedefs"):
            if entry.kind == cv.S_UDT and entry.fields is not None:
                if not self.budget.take(records=1):
                    self.budget.cut("typedefs")
                    break
                result[entry.fields["name"]] = entry.fields["type"]
        return result

    @_query
    def procedure_refs(self) -> list[dict[str, Any]]:
        """The global ``S_PROCREF`` records and the procedure each refers to (``None`` when it is not there)."""
        return [dict(row) for row in self._memo("procedure_refs", self._procedure_refs)]

    def _procedure_refs(self) -> tuple[dict[str, Any], ...]:
        result = []
        for entry in self._walk_globals("procedure_refs"):
            if entry.kind in (cv.S_PROCREF, cv.S_LPROCREF) and entry.fields is not None:
                if not self.budget.take(records=1):
                    self.budget.cut("procedure_refs")
                    break
                fields = entry.fields
                target = None
                module = fields["module"] - 1
                if 0 <= module < len(self.dbi.modules):
                    target = self._module_offsets(module).get(fields["symbol_offset"])
                result.append({"name": fields["name"], "module": module, "target": target})
        return tuple(result)

    def _walk_globals(self, query: str) -> tuple[SymbolEntry, ...]:
        """The global records ``query`` may visit: all of them, or as many as the budget pays for."""
        count = self.budget.grant("steps", len(self.globals))
        if count < len(self.globals):
            self.budget.cut(query)
        return self.globals[:count]

    def _module_offsets(self, module: int) -> dict[int, SymbolEntry]:
        """``{stream offset: record}`` of one module's symbols, built once per symbol stream (modules may share one)."""
        symbols = self.dbi.modules[module].symbols
        def build() -> dict[int, SymbolEntry]:
            count = self.budget.grant("steps", len(symbols))
            if count < len(symbols):
                self.budget.cut("procedure_refs")
            return {symbol.offset: symbol for symbol in symbols[:count]}

        return self._keep(self._cache.setdefault("module_offsets", {}), id(symbols), build)

    # -- types -------------------------------------------------------------------------------------

    def type_record(self, index: int) -> TypeRecord | None:
        return self.tpi.record(index)

    @_query
    def find_type(self, name: str) -> TypeRecord | None:
        """The definition (not a forward reference) of the structure, union or enumeration called ``name``."""
        return self._memo("definitions", self._definitions).get(name)

    def _definitions(self) -> dict[str, TypeRecord]:
        records = self.tpi.records[:self.budget.grant("steps", len(self.tpi.records))]
        if len(records) < len(self.tpi.records):
            self.budget.cut("find_type")
        definitions: dict[str, TypeRecord] = {}
        for record in records:
            fields = record.fields
            if record.kind in cv.TAG_LEAVES and fields is not None and not fields["properties"] & cv.PROP_FWDREF:
                definitions.setdefault(fields["name"], record)
        return definitions

    @_query
    def resolve(self, index: int) -> int:
        """A forward reference's definition (by name), or ``index`` itself."""
        record = self.type_record(index)
        if record is None or record.fields is None or record.kind not in cv.TAG_LEAVES:
            return index
        if not record.fields["properties"] & cv.PROP_FWDREF:
            return index
        definition = self.find_type(record.fields["name"])
        return definition.index if definition is not None else index

    @_query
    def field_list(self, index: int) -> list[Member]:
        """The members of a field list, following ``LF_INDEX`` continuations (each list at most once)."""
        return list(self._field_list(index))

    def _field_list(self, index: int) -> tuple[Member, ...]:
        """:meth:`field_list`, kept per index: every list it reads and every member it returns is paid for."""
        first = self.type_record(index)
        if first is None or first.kind != cv.LF_FIELDLIST or first.fields is None:
            return ()
        return self._keep(self._cache.setdefault("field_lists", {}), index, lambda: self._collect_field_list(index))

    def _collect_field_list(self, index: int) -> tuple[Member, ...]:
        members: list[Member] = []
        seen: set[int] = set()
        current: int | None = index
        while current is not None and current not in seen:
            seen.add(current)
            record = self.type_record(current)
            if record is None or record.kind != cv.LF_FIELDLIST or record.fields is None:
                break
            current = None
            items = record.fields["members"]
            if not self.budget.take(steps=1, records=len(items)):
                self.budget.cut("field_list")
                break
            for member in items:
                if member.kind == cv.LF_INDEX:
                    current = member.type_index
                else:
                    members.append(member)
        return tuple(members)

    @_query
    def layout(self, name: str) -> dict[str, Any] | None:
        """``{kind, size, members: [(name, offset, type text, bit position, bit size)]}`` of a named type."""
        record = self.find_type(name)
        if record is None or record.fields is None:
            return None
        known = self._keep(self._cache.setdefault("layouts", {}), name, lambda: self._layout(record))
        return dict(known, members=list(known["members"]))

    def _layout(self, record: TypeRecord) -> dict[str, Any]:
        fields = record.fields
        assert fields is not None
        result: dict[str, Any] = {"kind": record.kind, "size": fields.get("size"), "count": fields["count"]}
        entries: list[tuple[Any, ...]] = []
        for member in self._field_list(fields["field"]):
            if not self.budget.take(steps=1, records=1):
                self.budget.cut("layout")
                break
            if member.kind == cv.LF_ENUMERATE:
                entries.append((member.name, member.value))
                continue
            bit_position = bit_size = None
            member_type = member.type_index
            bitfield = self.type_record(member_type)
            if bitfield is not None and bitfield.kind == cv.LF_BITFIELD and bitfield.fields is not None:
                bit_position, bit_size = bitfield.fields["position"], bitfield.fields["length"]
                member_type = bitfield.fields["type"]
            entries.append((member.name, member.offset, self.type_text(member_type), bit_position, bit_size))
        result["members"] = tuple(entries)
        if record.kind == cv.LF_ENUM:
            result["underlying"] = self.type_text(fields["underlying"])
        return result

    @_query
    def type_size(self, index: int, depth: int = 0) -> int:
        """Size in bytes of a type (0 when unknown, for functions and for ``void``).

        Follows at most :data:`MAX_TYPE_TEXT_DEPTH` levels of modifiers,
        bit-fields and enumerations, each paid for once: the size of every
        index that names a record is kept.
        """
        if depth or index < cv.FIRST_TYPE_INDEX or self.type_record(index) is None:
            return self._type_size(index, depth)
        return self._keep(self._cache.setdefault("type_sizes", {}), index, lambda: self._type_size(index, 0))

    def _type_size(self, index: int, depth: int) -> int:
        if index < cv.FIRST_TYPE_INDEX:
            mode = (index >> 8) & 0xF
            if mode == cv.MODE_NEAR64:
                return 8
            if mode == cv.MODE_NEAR32:
                return 4
            entry = cv.SIMPLE_TYPES.get(index & 0xFF)
            return entry[1] if entry is not None and not mode else 0
        record = self.type_record(index)
        if record is None or record.fields is None or depth > MAX_TYPE_TEXT_DEPTH:
            return 0
        if not self.budget.take(steps=1):
            self.budget.cut("type_size")
            return 0
        fields = record.fields
        if record.kind == cv.LF_POINTER:
            return (fields["attributes"] >> 13) & 0x3F
        if record.kind in (cv.LF_MODIFIER, cv.LF_BITFIELD):
            return self._type_size(fields["type"], depth + 1)
        if record.kind == cv.LF_ENUM:
            return self._type_size(fields["underlying"], depth + 1)
        if record.kind in cv.TAG_LEAVES:
            resolved = self.type_record(self.resolve(index))
            return resolved.fields["size"] if resolved is not None and resolved.fields is not None else 0
        return fields.get("size", 0) if record.kind == cv.LF_ARRAY else 0

    @_query
    def type_text(self, index: int) -> str:
        """A C-like rendering of a type index (``int``, ``struct point *``, ``int (int, char const *)``).

        One rendering follows at most :data:`MAX_TYPE_TEXT_DEPTH` levels,
        visits at most :data:`MAX_TYPE_TEXT_STEPS` type indices and copies at
        most :data:`MAX_TYPE_TEXT_NAMES` characters of type names; what lies
        past those limits is shown as ``...``.  Each index is rendered once:
        later calls (and :meth:`functions`, :meth:`data` and :meth:`layout`)
        share its text.  All renderings of one file together use at most
        their share of the file's budget (:data:`TEXT_STEPS` plus
        :data:`TEXT_STEPS_PER_RECORD` indices per type record, :data:`TEXT_CHARS`
        plus :data:`TEXT_CHARS_PER_RECORD` characters per type record, and
        never more than half of the budget's allowance or what it has left);
        past that, a type not rendered yet is shown as ``...`` (and
        ``"type_text"`` is in ``budget.cuts``).
        """
        simple = cv.simple_type_name(index)
        if simple is not None:
            return simple
        if self.type_record(index) is None:
            return f"<type {index:#x}>"  # no record: nothing to render, follow or keep
        texts = self._cache.setdefault("type_text", {})
        known = texts.get(index)
        if known is not None:
            return known
        share, budget = self._text_budget(), self.budget
        steps_left, chars_left = min(share[0], budget.left("steps")), min(share[1], budget.left("chars"))
        if steps_left <= 0 or chars_left <= 0:
            budget.cut("type_text")
            return "..."
        limits = [min(MAX_TYPE_TEXT_STEPS, steps_left), min(MAX_TYPE_TEXT_NAMES, chars_left)]
        limited = limits[0] < MAX_TYPE_TEXT_STEPS or limits[1] < MAX_TYPE_TEXT_NAMES
        steps, names = limits
        # The rendering's limits are paid before it runs, so what it asks on the way (an array element's size)
        # cannot spend them a second time; afterwards what it did not use is given back and what it produced past
        # them (the few steps open levels take to return, the characters other than names) is paid.
        budget.spend("steps", steps)
        budget.spend("chars", names)
        provisional = budget.provisional
        budget.advanced += 1
        try:
            text = self._type_text(index, 0, limits)
        finally:
            budget.advanced -= 1
        used = steps - limits[0]
        budget.spend("steps", used - steps)
        budget.spend("chars", len(text) - names)
        share[0] -= used
        share[1] -= len(text)
        if limited and (limits[0] < 0 or limits[1] < 0):
            share[0] = share[1] = 0  # what was left ran out: this text is cut short and not kept
            budget.cut("type_text")
        elif budget.provisional == provisional:
            texts[index] = text  # cut only by its own limits: what every later rendering would give
        return text

    def _text_budget(self) -> list[int]:
        """The steps and characters left of the type text's share of the budget (see :meth:`type_text`)."""
        budget = self._cache.get("type_text_budget")
        if budget is None:
            records, allowance = len(self.tpi.records), self.budget.allowance
            budget = self._cache["type_text_budget"] = [
                min(TEXT_STEPS + TEXT_STEPS_PER_RECORD * records, allowance["steps"] // 2),
                min(TEXT_CHARS + TEXT_CHARS_PER_RECORD * records, allowance["chars"] // 2)]
        return budget

    def _type_text(self, index: int, depth: int, budget: list[int]) -> str:
        """One rendering; ``budget`` holds the steps and the characters of names it may still use."""
        budget[0] -= 1
        if budget[0] < 0 or budget[1] < 0:
            return "..."
        simple = cv.simple_type_name(index)
        if simple is not None:
            return simple
        if depth > MAX_TYPE_TEXT_DEPTH:
            return "..."
        record = self.type_record(index)
        if record is None:
            return f"<type {index:#x}>"
        fields = record.fields
        if fields is None:
            return f"<leaf {record.kind:#06x}>"
        kind = record.kind
        if kind in cv.TAG_LEAVES:
            keyword = {cv.LF_UNION: "union", cv.LF_ENUM: "enum", cv.LF_CLASS: "class"}.get(kind, "struct")
            budget[1] -= len(fields["name"])
            return f"{keyword} {fields['name'] if budget[1] >= 0 else '...'}"
        if kind == cv.LF_POINTER:
            return self._type_text(fields["type"], depth + 1, budget) + " *"
        if kind == cv.LF_MODIFIER:
            words = [word for bit, word in ((cv.MOD_CONST, "const"), (cv.MOD_VOLATILE, "volatile"))
                     if fields["attributes"] & bit]
            return " ".join([self._type_text(fields["type"], depth + 1, budget)] + words)
        if kind == cv.LF_ARRAY:
            element = self._type_text(fields["element"], depth + 1, budget)
            size = self.type_size(fields["element"])
            if size:
                return f"{element}[{fields['size'] // size}]"
            return f"{element}[{fields['size']} bytes]"
        if kind == cv.LF_BITFIELD:
            return f"{self._type_text(fields['type'], depth + 1, budget)} : {fields['length']}"
        if kind in (cv.LF_PROCEDURE, cv.LF_MFUNCTION):
            returns = self._type_text(fields["returns"], depth + 1, budget)
            arguments = self.type_record(fields["arglist"])
            texts = []
            if arguments is not None and arguments.kind == cv.LF_ARGLIST and arguments.fields is not None:
                for argument in arguments.fields["types"]:
                    if argument == cv.T_NOTYPE:  # the "..." of a variadic function: a step like any argument
                        budget[0] -= 1
                        texts.append("...")
                    else:
                        texts.append(self._type_text(argument, depth + 1, budget))
                    if budget[0] < 0 or budget[1] < 0:
                        break  # the budget ran out: the rest of a long list would only repeat "..."
            return f"{returns} ({', '.join(texts)})"
        return f"<leaf {kind:#06x}>"


# -- parsing ------------------------------------------------------------------------------------------------


def read_pdb(data: bytes) -> PdbFile:
    """Parse a PDB; raises :class:`ParseError` for anything malformed or inconsistent.

    The parse pays from a :class:`ReadBudget` sized from ``len(data)`` (and
    raises :class:`ParseError` when the file asks for more work than that);
    the returned file's queries pay from what is left (:attr:`PdbFile.budget`).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes-like, not {type(data).__name__}")
    raw = bytes(data)
    return _read_pdb(read_msf(raw), ReadBudget(len(raw)))


def _stream(msf: MsfFile, index: int, what: str) -> bytes:
    if index == _NO_STREAM:
        raise ParseError(f"the PDB has no {what} stream")
    try:
        return msf.stream(index)
    except ParseError as exc:
        raise ParseError(f"{what} stream: {exc.reason}") from None


@guard_parser
def _read_pdb(msf: MsfFile, budget: ReadBudget) -> PdbFile:
    info = _read_info(_stream(msf, 1, "PDB info"), budget)
    names = None
    if "/names" in info.named_streams:
        names = _read_string_table(_stream(msf, info.named_streams["/names"], "/names"), budget)
    tpi = _read_type_stream(msf, 2, "TPI", budget)
    ipi = _read_type_stream(msf, 4, "IPI", budget)
    dbi = _read_dbi(msf, _stream(msf, 3, "DBI"), budget)
    section_headers: tuple[SectionHeader, ...] = ()
    if len(dbi.debug_streams) > 5 and dbi.debug_streams[5] != _NO_STREAM:
        section_headers = _read_section_headers(_stream(msf, dbi.debug_streams[5], "section header"), budget)
    records = _read_symbols(_stream(msf, dbi.symbols_stream, "symbol record"), 0, "symbol record stream", budget)
    by_offset = {entry.offset: entry for entry in records}
    global_offsets = _read_hash_table(ByteReader(_stream(msf, dbi.globals_stream, "global symbol")), by_offset,
                                      "global symbol stream", budget)
    publics_data = _stream(msf, dbi.publics_stream, "public symbol")
    public_offsets, address_map = _read_publics(publics_data, by_offset, budget)
    publics = []
    for offset in public_offsets:
        entry = by_offset[offset]
        if entry.kind != cv.S_PUB32 or entry.fields is None:
            raise ParseError(f"the public hash table refers to a {entry.kind:#06x} record", offset)
        fields = entry.fields
        rva = None
        if 1 <= fields["segment"] <= len(section_headers):
            rva = section_headers[fields["segment"] - 1].virtual_address + fields["offset"]
        publics.append(PublicSymbol(fields["name"], fields["segment"], fields["offset"], fields["flags"], rva))
    # The address map lists the same records as the hash table (checked above), so each one is a public symbol.
    keys = [(by_offset[offset].fields["segment"], by_offset[offset].fields["offset"]) for offset in address_map]
    if keys != sorted(keys):
        raise ParseError("the public address map is not sorted by section and offset")
    globals_ = tuple(by_offset[offset] for offset in global_offsets)
    return PdbFile(msf, info, names, tpi, ipi, dbi, section_headers, tuple(records), tuple(publics), globals_,
                   tuple(address_map), by_offset, budget=budget)


def _read_info(data: bytes, budget: ReadBudget | None = None) -> PdbInfo:
    budget = ReadBudget(len(data)) if budget is None else budget
    reader = ByteReader(data)
    if len(data) < INFO_HEADER_SIZE:
        raise ParseError("the PDB info stream is truncated", 0)
    version, signature, age = reader.u32(), reader.u32(), reader.u32()
    guid = uuid.UUID(bytes_le=reader.read(16))
    names_size = reader.u32()
    names = reader.read(names_size)
    size, capacity = reader.u32(), reader.u32()
    if capacity == 0 or capacity > MAX_NAMED_STREAMS or size > capacity:
        raise ParseError(f"invalid named stream map (size {size}, capacity {capacity})", reader.pos - 8)
    present = _set_bits(_bit_vector(reader, "present", budget), capacity)
    deleted = _bit_vector(reader, "deleted", budget)
    if len(present) != size or any(bucket >= capacity for bucket in present):
        raise ParseError("the named stream map's present bits do not match its size and capacity")
    if any(bucket // 32 < len(deleted) and deleted[bucket // 32] >> (bucket % 32) & 1 for bucket in present):
        raise ParseError("a named stream map bucket is both present and deleted")
    occupied = [0] * capacity
    for bucket in present:
        occupied[bucket] = 1
    run = _occupied_runs(occupied)
    named: dict[str, int] = {}
    for bucket in present:
        offset, stream = reader.u32(), reader.u32()
        raw = _cstring(names, offset, "a stream name")
        budget.require("chars", len(raw), "the named stream names")
        # Linear probing finds the entry only if every bucket from its home to its own is occupied.
        if (bucket - named_stream_bucket(raw, capacity)) % capacity > run[bucket]:
            raise ParseError(f"named stream {raw!r} cannot be found from its hash bucket")
        named[raw.decode("utf-8", "replace")] = stream
    reader.u32()  # niMac
    budget.require("records", len(named) + reader.remaining // 4, "the PDB info stream entries")
    features = [reader.u32() for _ in range(reader.remaining // 4)]
    return PdbInfo(version, signature, age, guid, named, tuple(features))


def _bit_vector(reader: ByteReader, what: str, budget: ReadBudget) -> list[int]:
    words = reader.u32()
    if words > reader.remaining // 4:
        raise ParseError(f"the {what} bit vector is longer than its stream", reader.pos - 4)
    budget.require("steps", words, f"the {what} bit vector words")
    return [reader.u32() for _ in range(words)]


def _set_bits(words: list[int], limit: int) -> list[int]:
    """The positions of the set bits, in order; more than ``limit`` of them is an error (they are not all read)."""
    bits = []
    for index, word in enumerate(words):
        while word:
            low = word & -word
            bits.append(index * 32 + low.bit_length() - 1)
            if len(bits) > limit:
                raise ParseError("the named stream map's present bits do not match its size and capacity")
            word ^= low
    return bits


def _read_string_table(data: bytes, budget: ReadBudget | None = None) -> dict[int, str]:
    """``{offset: string}`` of a ``/names`` stream, after checking its hash table.

    Every bucket may name any offset, so each string read and hashed is paid
    for (``chars``): buckets that repeat one long string, or point into the
    middle of others, cannot make the work grow faster than the budget.
    """
    budget = ReadBudget(len(data)) if budget is None else budget
    reader = ByteReader(data)
    if reader.u32() != STRING_TABLE_SIGNATURE:
        raise ParseError("the /names stream has a bad signature", 0)
    version = reader.u32()
    if version not in (1, 2):
        raise ParseError(f"unknown /names hash version {version}", 4)
    size = reader.u32()
    buffer = reader.read(size)
    count = reader.u32()
    if count > reader.remaining // 4:
        raise ParseError("the /names bucket array is longer than the stream", reader.pos - 4)
    budget.require("steps", count, "the /names buckets")
    buckets = [reader.u32() for _ in range(count)]
    name_count = reader.u32()
    strings: dict[int, str] = {}
    hasher = hash_v1 if version == 1 else hash_v2
    run = _occupied_runs(buckets)
    for slot, offset in enumerate(buckets):
        if not offset:
            continue
        raw = _cstring(buffer, offset, "a /names entry")
        budget.require("chars", len(raw) + 1, "the /names strings")
        home = hasher(raw) % count
        # Linear probing finds the entry only if every bucket from its home to its slot is occupied.
        if (slot - home) % count > run[slot]:
            raise ParseError(f"/names entry {raw!r} cannot be found from its hash bucket")
        strings[offset] = raw.decode("utf-8", "replace")
    if name_count != len(strings):
        raise ParseError(f"/names claims {name_count} strings but its hash table holds {len(strings)}")
    return strings


def _occupied_runs(buckets: list[int]) -> list[int]:
    """For each bucket, how many occupied buckets directly precede it (circularly, capped at the table size)."""
    count = len(buckets)
    run = [0] * count
    if not count or all(buckets):
        return [count] * count
    start = next(index for index in range(count) if not buckets[index])  # an empty bucket ends every run
    length = 0
    for step in range(1, count + 1):
        index = (start + step) % count
        run[index] = length
        length = length + 1 if buckets[index] else 0
    return run


def _cstring(buffer: bytes, offset: int, what: str) -> bytes:
    if not 0 <= offset < len(buffer):
        raise ParseError(f"{what} offset {offset:#x} is outside its buffer")
    end = buffer.find(b"\x00", offset, offset + MAX_TABLE_STRING + 1)
    if end < 0:
        raise ParseError(f"{what} is not NUL-terminated within {MAX_TABLE_STRING} bytes", offset)
    return buffer[offset:end]


# -- type records -------------------------------------------------------------------------------------------


def _read_type_stream(msf: MsfFile, index: int, what: str, budget: ReadBudget) -> TypeStream:
    data = _stream(msf, index, what)
    reader = ByteReader(data)
    version, header_size, begin, end, record_bytes = (reader.u32() for _ in range(5))
    hash_stream, _aux, key_size, buckets = reader.u16(), reader.u16(), reader.u32(), reader.u32()
    value_offset, value_length = reader.sint(4), reader.u32()
    index_offset, index_length = reader.sint(4), reader.u32()
    reader.skip(8)  # hash adjustment table
    if header_size < 56 or header_size > len(data) or record_bytes > len(data) - header_size:
        raise ParseError(f"the {what} header sizes do not fit the stream", 4)
    if begin != cv.FIRST_TYPE_INDEX or end < begin or end - begin > record_bytes // 4:
        raise ParseError(f"the {what} type index range {begin:#x} to {end:#x} is invalid", 8)
    budget.require("records", end - begin, f"the {what} records")
    records = []
    body = ByteReader(data, header_size, record_bytes)
    type_index = begin
    while not body.at_end:
        start = body.pos
        if type_index == end:
            # Only the records the header claims were paid for: one more is never decoded.
            raise ParseError(f"the {what} stream holds more records than the {end - begin} its header says", start)
        length = body.u16()
        if length < 2:
            raise ParseError(f"{what} record {type_index:#x} is too short", start)
        record = body.sub(body.pos, length)
        body.skip(length)
        kind = record.u16()
        payload = record.read(record.remaining)
        fields = _decode_type(kind, payload)
        if fields is not None and kind in (cv.LF_FIELDLIST, cv.LF_ARGLIST):
            # What one record decodes is bounded by its length; it is paid before the next record is read.
            budget.require("records", len(fields["members" if kind == cv.LF_FIELDLIST else "types"]),
                           f"the {what} field-list members and argument types")
        records.append(TypeRecord(type_index, kind, payload, fields))
        type_index += 1
    if type_index != end:
        raise ParseError(f"the {what} stream holds {type_index - begin} records, its header says {end - begin}")
    hash_values: tuple[int, ...] = ()
    offsets: tuple[tuple[int, int], ...] = ()
    if hash_stream != _NO_STREAM:
        hashes = ByteReader(_stream(msf, hash_stream, f"{what} hash"))
        if key_size != 4 or not buckets:
            raise ParseError(f"unsupported {what} hash layout (key size {key_size}, {buckets} buckets)")
        if value_length != 4 * len(records) and value_length:
            raise ParseError(f"the {what} hash value buffer does not hold one value per record")
        values = hashes.sub(_window(hashes, value_offset, value_length), value_length)
        budget.require("steps", value_length // 4, f"the {what} hash values")
        hash_values = tuple(values.u32() for _ in range(value_length // 4))
        if any(value >= buckets for value in hash_values):
            raise ParseError(f"a {what} hash value is not below the bucket count")
        if index_length % 8:
            raise ParseError(f"the {what} index offset buffer is not made of 8-byte entries")
        entries = hashes.sub(_window(hashes, index_offset, index_length), index_length)
        budget.require("steps", index_length // 8, f"the {what} index offsets")
        offsets = tuple((entries.u32(), entries.u32()) for _ in range(index_length // 8))
    return TypeStream(version, begin, end, None if hash_stream == _NO_STREAM else hash_stream, buckets,
                      tuple(records), hash_values, offsets)


def _window(reader: ByteReader, offset: int, length: int) -> int:
    if offset < 0 or offset > reader.end or length > reader.end - offset:
        raise ParseError("a hash buffer lies outside the hash stream", offset)
    return offset


def _decode_type(kind: int, payload: bytes) -> dict[str, Any] | None:
    try:
        return _decode_type_fields(kind, ByteReader(payload))
    except ParseError:
        return None


def _decode_type_fields(kind: int, reader: ByteReader) -> dict[str, Any] | None:
    if kind == cv.LF_MODIFIER:
        return {"type": reader.u32(), "attributes": reader.u16()}
    if kind == cv.LF_POINTER:
        return {"type": reader.u32(), "attributes": reader.u32()}
    if kind == cv.LF_PROCEDURE:
        returns = reader.u32()
        convention, attributes, count, arglist = reader.u8(), reader.u8(), reader.u16(), reader.u32()
        return {"returns": returns, "convention": convention, "attributes": attributes, "count": count,
                "arglist": arglist}
    if kind == cv.LF_MFUNCTION:
        returns, class_type, this_type = reader.u32(), reader.u32(), reader.u32()
        convention, attributes, count, arglist = reader.u8(), reader.u8(), reader.u16(), reader.u32()
        return {"returns": returns, "class": class_type, "this": this_type, "convention": convention,
                "attributes": attributes, "count": count, "arglist": arglist}
    if kind == cv.LF_ARGLIST:
        count = reader.u32()
        if count > reader.remaining // 4:
            raise ParseError("argument list longer than its record")
        return {"types": tuple(reader.u32() for _ in range(count))}
    if kind == cv.LF_FIELDLIST:
        return {"members": tuple(_read_field_list(reader))}
    if kind == cv.LF_BITFIELD:
        return {"type": reader.u32(), "length": reader.u8(), "position": reader.u8()}
    if kind == cv.LF_ARRAY:
        element, index_type = reader.u32(), reader.u32()
        size = cv.read_numeric(reader)
        return {"element": element, "index_type": index_type, "size": size, "name": cv.decode_name(reader)}
    if kind in cv.CLASS_LEAVES:
        count, properties, field_list = reader.u16(), reader.u16(), reader.u32()
        derived, shape = reader.u32(), reader.u32()
        size = cv.read_numeric(reader)
        return _tag_names(reader, {"count": count, "properties": properties, "field": field_list,
                                   "derived": derived, "shape": shape, "size": size})
    if kind == cv.LF_UNION:
        count, properties, field_list = reader.u16(), reader.u16(), reader.u32()
        size = cv.read_numeric(reader)
        return _tag_names(reader, {"count": count, "properties": properties, "field": field_list, "size": size})
    if kind == cv.LF_ENUM:
        count, properties, underlying, field_list = reader.u16(), reader.u16(), reader.u32(), reader.u32()
        return _tag_names(reader, {"count": count, "properties": properties, "underlying": underlying,
                                   "field": field_list})
    return None


def _tag_names(reader: ByteReader, fields: dict[str, Any]) -> dict[str, Any]:
    """Add a user-defined type's name (and its unique name, when the record has one) to ``fields``."""
    raw = reader.cstring(0xFFFF)
    fields["raw_name"] = raw
    fields["name"] = raw.decode("utf-8", "replace")
    fields["unique_name"] = None
    if fields["properties"] & cv.PROP_HAS_UNIQUE_NAME and not reader.at_end:
        fields["unique_name"] = reader.cstring(0xFFFF)
    return fields


def _skip_padding(reader: ByteReader) -> None:
    while not reader.at_end and reader.peek(1)[0] >= 0xF0:
        reader.skip(1)


def _read_field_list(reader: ByteReader) -> list[Member]:
    """Decode a field list's sub-records; an unknown sub-record kind is an error (its length is unknown)."""
    members = []
    while not reader.at_end:
        kind = reader.u16()
        if kind == cv.LF_MEMBER:
            reader.u16()
            type_index = reader.u32()
            offset = cv.read_numeric(reader)
            members.append(Member(kind, cv.decode_name(reader), type_index, offset))
        elif kind == cv.LF_ENUMERATE:
            reader.u16()
            value = cv.read_numeric(reader)
            members.append(Member(kind, cv.decode_name(reader), value=value))
        elif kind == cv.LF_BCLASS:
            reader.u16()
            type_index = reader.u32()
            members.append(Member(kind, None, type_index, cv.read_numeric(reader)))
        elif kind in (cv.LF_VBCLASS, cv.LF_IVBCLASS):
            reader.u16()
            type_index = reader.u32()
            reader.u32()
            cv.read_numeric(reader)
            cv.read_numeric(reader)
            members.append(Member(kind, None, type_index))
        elif kind == cv.LF_INDEX:
            reader.u16()
            members.append(Member(kind, None, reader.u32()))
        elif kind == cv.LF_VFUNCTAB:
            reader.u16()
            members.append(Member(kind, None, reader.u32()))
        elif kind == cv.LF_STMEMBER:
            reader.u16()
            type_index = reader.u32()
            members.append(Member(kind, cv.decode_name(reader), type_index))
        elif kind == cv.LF_METHOD:
            reader.u16()
            type_index = reader.u32()
            members.append(Member(kind, cv.decode_name(reader), type_index))
        elif kind == cv.LF_ONEMETHOD:
            attributes = reader.u16()
            type_index = reader.u32()
            if (attributes >> 2) & 0x7 in (4, 6):  # introducing virtual: a virtual-table offset follows
                reader.u32()
            members.append(Member(kind, cv.decode_name(reader), type_index))
        elif kind == cv.LF_NESTTYPE:
            reader.u16()
            type_index = reader.u32()
            members.append(Member(kind, cv.decode_name(reader), type_index))
        else:
            raise ParseError(f"unknown field-list entry {kind:#06x}", reader.pos - 2)
        _skip_padding(reader)
    return members


# -- DBI -------------------------------------------------------------------------------------------------


def _read_dbi(msf: MsfFile, data: bytes, budget: ReadBudget) -> DbiData:
    reader = ByteReader(data)
    signature, version, age = reader.sint(4), reader.u32(), reader.u32()
    globals_stream, build_number, publics_stream, _dll, symbols_stream, _rbld = (reader.u16() for _ in range(6))
    sizes = [reader.sint(4) for _ in range(5)]
    reader.u32()  # MFC type server index
    debug_size, ec_size = reader.sint(4), reader.sint(4)
    flags, machine = reader.u16(), reader.u16()
    reader.skip(4)
    if signature != -1:
        raise ParseError(f"unexpected DBI version signature {signature}", 0)
    module_size, contribution_size, map_size, file_size, server_size = sizes
    lengths = [module_size, contribution_size, map_size, file_size, server_size, ec_size, debug_size]
    if any(length < 0 for length in lengths) or sum(lengths) > reader.remaining:
        raise ParseError("the DBI substream sizes do not fit the stream", 24)
    modules_reader = reader.sub(reader.pos, module_size)
    reader.skip(module_size)
    contributions_reader = reader.sub(reader.pos, contribution_size)
    reader.skip(contribution_size)
    map_reader = reader.sub(reader.pos, map_size)
    reader.skip(map_size + file_size + server_size + ec_size)
    debug_reader = reader.sub(reader.pos, debug_size)
    modules = []
    parsed: dict[int, tuple[int, tuple[SymbolEntry, ...]]] = {}  # stream: (symbol byte count, records)
    while not modules_reader.at_end:
        budget.require("records", 1, "the DBI module records")
        start = modules_reader.pos
        modules_reader.skip(4)
        section = modules_reader.u16()
        modules_reader.skip(26)
        modules_reader.u16()  # flags
        stream, symbol_bytes, c11_bytes, c13_bytes = (modules_reader.u16(), modules_reader.u32(),
                                                      modules_reader.u32(), modules_reader.u32())
        modules_reader.skip(16)
        name = modules_reader.cstring(4096).decode("utf-8", "replace")
        object_name = modules_reader.cstring(4096).decode("utf-8", "replace")
        modules_reader.seek(min(start + -(-(modules_reader.pos - start) // 4) * 4, modules_reader.end))
        symbols: tuple[SymbolEntry, ...] = ()
        if stream != _NO_STREAM:
            # Each stream is parsed once, however many module records name it: they share its records (a linker
            # gives every module a stream of its own, so records that name one stream must agree on its size).
            known = parsed.get(stream)
            if known is not None:
                if known[0] != symbol_bytes:
                    raise ParseError(f"module {name!r} gives stream {stream} {symbol_bytes} symbol bytes, an "
                                     f"earlier module record {known[0]}")
                symbols = known[1]
            else:
                module_data = _stream(msf, stream, f"module {name!r} symbol")
                if symbol_bytes < 4 or symbol_bytes > len(module_data):
                    raise ParseError(f"module {name!r} claims {symbol_bytes} symbol bytes")
                budget.require("steps", symbol_bytes // 4, "the module symbol streams")
                if int.from_bytes(module_data[:4], "little") != cv.CV_SIGNATURE_C13:
                    raise ParseError(f"module {name!r} symbols do not start with the C13 signature")
                symbols = tuple(_read_symbols(module_data[:symbol_bytes], 4, f"module {name!r} symbols", budget))
                parsed[stream] = (symbol_bytes, symbols)
        modules.append(ModuleData(name, object_name, stream, symbol_bytes, c11_bytes, c13_bytes, section, symbols))
    contributions = []
    if contribution_size:
        contribution_version = contributions_reader.u32()
        entry_size = 28 if contribution_version == 0xEFFE0000 + 19970605 else 32
        if contribution_version not in (0xEFFE0000 + 19970605, 0xEFFE0000 + 20140516) or \
                contributions_reader.remaining % entry_size:
            raise ParseError("unknown or misaligned section contribution substream")
        budget.require("records", contributions_reader.remaining // entry_size, "the section contributions")
        while not contributions_reader.at_end:
            section = contributions_reader.u16()
            contributions_reader.skip(2)
            offset, size, characteristics = (contributions_reader.u32(), contributions_reader.u32(),
                                             contributions_reader.u32())
            module = contributions_reader.u16()
            contributions_reader.skip(entry_size - 18)
            contributions.append(SectionContribution(section, offset, size, characteristics, module))
    section_map = []
    if map_size:
        count, _logical = map_reader.u16(), map_reader.u16()
        if count * 20 > map_reader.remaining:
            raise ParseError("the section map is longer than its substream")
        budget.require("records", count, "the section map entries")
        for _ in range(count):
            entry_flags = map_reader.u16()
            map_reader.skip(4)
            frame = map_reader.u16()
            map_reader.skip(4)
            section_offset = map_reader.u32()
            section_map.append((entry_flags, frame, section_offset, map_reader.u32()))
    budget.require("records", debug_size // 2, "the DBI debug header")
    debug_streams = tuple(debug_reader.u16() for _ in range(debug_size // 2))
    return DbiData(version, age, globals_stream, publics_stream, symbols_stream, build_number, machine, flags,
                   tuple(modules), tuple(contributions), tuple(section_map), debug_streams)


def _read_section_headers(data: bytes, budget: ReadBudget | None = None) -> tuple[SectionHeader, ...]:
    budget = ReadBudget(len(data)) if budget is None else budget
    if len(data) % 40:
        raise ParseError("the section header stream is not made of 40-byte headers")
    budget.require("records", len(data) // 40, "the section headers")
    headers = []
    for position in range(0, len(data), 40):
        raw = data[position:position + 40]
        reader = ByteReader(raw)
        name = reader.read(8).rstrip(b"\x00").decode("utf-8", "replace")
        virtual_size, virtual_address = reader.u32(), reader.u32()
        reader.skip(20)  # raw size and pointer, relocation and line number pointers and counts
        headers.append(SectionHeader(name, virtual_size, virtual_address, reader.u32(), raw))
    return tuple(headers)


# -- symbol records ---------------------------------------------------------------------------------------


def _read_symbols(data: bytes, start: int, what: str, budget: ReadBudget | None = None) -> list[SymbolEntry]:
    """The records of a symbol stream from ``start``, each paid for (``records``) before it is decoded."""
    budget = ReadBudget(len(data)) if budget is None else budget
    reader = ByteReader(data, start)
    entries = []
    while not reader.at_end:
        budget.require("records", 1, f"the records of the {what}")
        offset = reader.pos
        length = reader.u16()
        if length < 2:
            raise ParseError(f"{what}: a record is too short", offset)
        record = reader.sub(reader.pos, length)
        reader.skip(length)
        kind = record.u16()
        payload = record.read(record.remaining)
        entries.append(SymbolEntry(offset, kind, payload, _decode_symbol(kind, payload)))
    return entries


def _decode_symbol(kind: int, payload: bytes) -> dict[str, Any] | None:
    """The fields of the symbol kinds this reader knows (``None`` for others or a malformed payload).

    Named records also carry ``raw_name``, the name's bytes (what the hash tables hash).
    """
    reader = ByteReader(payload)
    try:
        fields = _symbol_fields(kind, reader)
        if fields is None:
            return None
        raw = reader.cstring(0xFFFF)
    except ParseError:
        return None
    fields["raw_name"] = raw
    fields["name"] = raw.decode("utf-8", "replace")
    return fields


def _symbol_fields(kind: int, reader: ByteReader) -> dict[str, Any] | None:
    if kind == cv.S_PUB32:
        return {"flags": reader.u32(), "offset": reader.u32(), "segment": reader.u16()}
    if kind in _DATA_KINDS:
        return {"type": reader.u32(), "offset": reader.u32(), "segment": reader.u16()}
    if kind in _PROC_KINDS:
        fields = {"parent": reader.u32(), "end": reader.u32(), "next": reader.u32(), "length": reader.u32()}
        reader.skip(8)
        fields.update(type=reader.u32(), offset=reader.u32(), segment=reader.u16(), flags=reader.u8())
        return fields
    if kind in _REF_KINDS:
        reader.skip(4)
        return {"symbol_offset": reader.u32(), "module": reader.u16()}
    if kind == cv.S_UDT:
        return {"type": reader.u32()}
    if kind == cv.S_CONSTANT:
        return {"type": reader.u32(), "value": cv.read_numeric(reader)}
    if kind == cv.S_OBJNAME:
        return {"signature": reader.u32()}
    if kind == cv.S_LOCAL:
        return {"type": reader.u32(), "flags": reader.u16()}
    if kind == cv.S_REGREL32:
        return {"offset": reader.u32(), "type": reader.u32(), "register": reader.u16()}
    return None


def _read_hash_table(reader: ByteReader, records: dict[int, SymbolEntry], what: str,
                     budget: ReadBudget | None = None) -> list[int]:
    """Symbol stream offsets of a GSI hash table's records, after checking every record is in its hash bucket.

    A table may list one record many times, so each record's name is hashed
    once, and the names hashed and compared are paid for (``chars``): a long
    name repeated down a chain cannot make the check grow past the budget.
    """
    budget = ReadBudget(reader.remaining) if budget is None else budget
    signature, version, records_size, bucket_size = reader.u32(), reader.u32(), reader.u32(), reader.u32()
    if signature != GSI_HASH_SIGNATURE or version != GSI_HASH_VERSION:
        raise ParseError(f"the {what} hash table has an unknown header", 0)
    if records_size % 8 or records_size > reader.remaining or bucket_size > reader.remaining - records_size:
        raise ParseError(f"the {what} hash table sizes do not fit the stream", 8)
    budget.require("steps", records_size // 8, f"the {what} hash records")
    offsets = []
    for _ in range(records_size // 8):
        offset, _references = reader.u32(), reader.u32()
        if offset - 1 not in records:
            raise ParseError(f"the {what} hash table refers to offset {offset - 1:#x}, not a record start")
        offsets.append(offset - 1)
    if bucket_size < BITMAP_WORDS * 4:
        raise ParseError(f"the {what} bucket bitmap is truncated")
    bitmap = [reader.u32() for _ in range(BITMAP_WORDS)]
    buckets = [index for index in range(IPHR_HASH) if bitmap[index // 32] >> (index % 32) & 1]
    if bitmap[IPHR_HASH // 32] >> (IPHR_HASH % 32) & 1:
        raise ParseError(f"the {what} free-list bucket is not empty")
    if bucket_size != (BITMAP_WORDS + len(buckets)) * 4:
        raise ParseError(f"the {what} bucket offsets do not match the bitmap")
    starts = [reader.u32() for _ in buckets]
    if any(start % HR_OFFSET_CALC_SIZE for start in starts):
        raise ParseError(f"a {what} bucket offset is not a multiple of {HR_OFFSET_CALC_SIZE}")
    starts = [start // HR_OFFSET_CALC_SIZE for start in starts]
    if starts != sorted(starts) or (starts and (starts[0] != 0 or starts[-1] >= len(offsets))) or \
            len(set(starts)) != len(starts) or (not starts and offsets):
        raise ParseError(f"the {what} bucket offsets are not increasing chain starts")
    homes: dict[int, int] = {}  # each record's bucket, hashed once however often the table lists it
    for position, bucket in enumerate(buckets):
        stop = starts[position + 1] if position + 1 < len(starts) else len(offsets)
        previous = None
        for offset in offsets[starts[position]:stop]:
            fields = records[offset].fields
            if fields is None:
                continue  # a record kind this reader does not decode: its name (and bucket) is unknown
            name = fields["raw_name"]
            home = homes.get(offset)
            if home is None:
                budget.require("chars", len(name), f"the {what} names")
                home = homes[offset] = hash_v1(name) % IPHR_HASH
            if home != bucket:
                raise ParseError(f"the {what} record at {offset:#x} is not in the bucket of its name")
            # Lookups stop early in a sorted chain, so a record out of order could not be found.  (The same record
            # twice in a row compares equal; names of equal length are compared byte by byte, and paid for.)
            if previous is not None and previous is not name:
                if len(previous) == len(name):
                    budget.require("chars", len(name), f"the {what} names")
                if gsi_compare(previous, name) > 0:
                    raise ParseError(f"the {what} bucket {bucket} is not in name order")
            previous = name
    return offsets


def _read_publics(data: bytes, records: dict[int, SymbolEntry],
                  budget: ReadBudget | None = None) -> tuple[list[int], list[int]]:
    budget = ReadBudget(len(data)) if budget is None else budget
    reader = ByteReader(data)
    if len(data) < PSI_HEADER_SIZE:
        raise ParseError("the public symbol stream is truncated", 0)
    hash_size, map_size = reader.u32(), reader.u32()
    reader.skip(PSI_HEADER_SIZE - 8)
    if hash_size > reader.remaining or map_size % 4 or map_size > reader.remaining - hash_size:
        raise ParseError("the public symbol stream sizes do not fit the stream", 0)
    offsets = _read_hash_table(reader.sub(reader.pos, hash_size), records, "public symbol stream", budget)
    reader.skip(hash_size)
    budget.require("steps", map_size // 4, "the public address map")
    address_map = [reader.u32() for _ in range(map_size // 4)]
    if sorted(address_map) != sorted(offsets):
        raise ParseError("the public address map and hash table list different records")
    return offsets, address_map
