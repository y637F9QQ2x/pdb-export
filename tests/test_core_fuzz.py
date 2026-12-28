"""Seeded fuzzing of the PDB reader: whole-file mutations and mutations of single streams.

Every input must either parse or raise :class:`ParseError` that is not
flagged ``internal`` (``guard_parser`` sets the flag when it had to convert an
unexpected low-level exception); no other exception may escape, and the
reader must not hang.  Inputs that parse are also run through the reader's
query helpers.  Stream-level mutations rebuild a valid container around one
mutated stream so that the deeper parsers (type records, symbols, hash
tables) see the damage instead of the container check.
"""

from __future__ import annotations

import os
import random
import sys

import pytest
from amplifiers import AMPLIFIERS
from samples import GUID, SECTIONS

from pdb_export.core import codeview as cv
from pdb_export.core import reader as reader_module
from pdb_export.core.errors import ParseError
from pdb_export.core.models import DataSymbol, Enumerator, ExportLevel, Function, Member, PdbModel, TypeInfo, TypeKind
from pdb_export.core.msf import build_msf, read_msf
from pdb_export.core.reader import ReadBudget, read_pdb
from pdb_export.core.writer import STREAM_MODULE, write_pdb

SEED = 42
FILE_ITERATIONS = 2000
STREAM_ITERATIONS = 3000
INTERESTING_BYTES = (0x00, 0x01, 0x7F, 0x80, 0xF0, 0xFF)
INTERESTING_INTS = (0, 1, 2, 3, 4, 0x7F, 0x80, 0xFF, 0x100, 0x1000, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF,
                    0x80000000, 0xFFFFFFF0, 0xFFFFFFFF)
K = TypeKind


def small_model(machine: int = 0x8664) -> PdbModel:
    pointer = 4 if machine == 0x14C else 8
    types = (
        TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("char", K.CHAR, 1, "char"),
        TypeInfo("char*", K.POINTER, pointer, target="char"),
        TypeInfo("struct s", K.STRUCT, 8, "s", members=(Member("a", 0, "int"), Member("b", 4, "int", 3, 2))),
        TypeInfo("struct s*", K.POINTER, pointer, target="struct s"),
        TypeInfo("union u", K.UNION, 4, "u", members=(Member("i", 0, "int"),)),
        TypeInfo("enum e", K.ENUM, 4, "e", target="int", enumerators=(Enumerator("A", -1), Enumerator("B", 70000))),
        TypeInfo("int[3]", K.ARRAY, 12, target="int", count=3),
        TypeInfo("f", K.FUNCTION, target="int", params=("char*", "struct s*"), variadic=True),
        TypeInfo("s_t", K.TYPEDEF, name="s_t", target="struct s"),
    )
    functions = (Function("main", 0x1000, 0x20, "f", param_names=("argv",)), Function("helper", 0x1020, 8),
                 Function("?m@@YAXXZ", 0x1030, 4, public_name="?m@@YAXXZ"))
    data = (DataSymbol("g", 0x3000, "s_t"), DataSymbol("e", 0x3008, "enum e"), DataSymbol("u", 0x3010, "union u"),
            DataSymbol("table", 0x3020, "int[3]"), DataSymbol("raw", 0x3030))
    return PdbModel(GUID, 2, machine, SECTIONS, functions, data, types)


def corpus() -> list[bytes]:
    return [write_pdb(small_model()).data, write_pdb(small_model(0x14C), ExportLevel.PROTOTYPES).data,
            write_pdb(small_model(), ExportLevel.PUBLICS).data]


def mutate(rng: random.Random, data: bytes, in_place: float = 0.6) -> bytes:
    """1 to 4 random mutations; with probability ``in_place`` only length-preserving ones."""
    buf = bytearray(data)
    keep_length = rng.random() < in_place
    for _ in range(rng.randint(1, 4)):
        if not buf:
            buf += bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
            continue
        position = rng.randrange(len(buf))
        choice = rng.randrange(4) if keep_length else rng.randrange(7)
        if choice == 0:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice == 1:
            buf[position] = rng.choice(INTERESTING_BYTES)
        elif choice == 2:
            width = rng.choice((1, 2, 4))
            value = rng.choice(INTERESTING_INTS) & ((1 << (8 * width)) - 1)
            raw = value.to_bytes(width, "little")[:len(buf) - position]
            buf[position:position + len(raw)] = raw
        elif choice == 3:
            buf[position] = rng.randrange(256)
        elif choice == 4:
            del buf[rng.randrange(len(buf)):]
        elif choice == 5:
            buf[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        else:
            del buf[position:position + rng.randint(1, 32)]
    return bytes(buf)


def exercise(data: bytes) -> bool:
    """Parse ``data``; on success run the query helpers.  Returns whether it parsed."""
    try:
        pdb = read_pdb(data)
    except ParseError as exc:
        assert not exc.internal, f"internal parser error: {exc}"
        return False
    pdb.functions()
    pdb.data()
    pdb.typedefs()
    pdb.procedure_refs()
    for name in ("s", "u", "e", "missing"):
        pdb.layout(name)
    for index in list(range(0x1000, pdb.tpi.index_end + 2)) + [0, 0x74, 0x674, 0x7FFFFFFF]:
        pdb.type_text(index)
        pdb.type_size(index)
    return True


def test_whole_file_mutations():
    rng = random.Random(SEED)
    seeds = corpus()
    parsed = 0
    for _ in range(FILE_ITERATIONS):
        seed = rng.choice(seeds)
        if rng.random() < 0.5:
            # Aim at the super block, the block map and the directory, where a flip is most damaging.
            meta = read_msf(seed)
            hot = [0, meta.block_map_block * meta.block_size] + [block * meta.block_size
                                                                 for block in meta.directory_blocks]
            start = rng.choice(hot)
            window = seed[start:start + 256]
            data = seed[:start] + mutate(rng, window, 1.0) + seed[start + len(window):]
        else:
            data = mutate(rng, seed)
        parsed += exercise(data)
    assert parsed > 50  # some mutations hit padding or unused bytes and still parse


@pytest.mark.parametrize("seed_index", [0, 1, 2])
def test_single_stream_mutations(seed_index):
    rng = random.Random(SEED + seed_index)
    base = corpus()[seed_index]
    streams = [stream or b"" for stream in read_msf(base).streams]
    parsed = 0
    for _ in range(STREAM_ITERATIONS // 3):
        index = rng.randrange(1, len(streams))
        mutated = list(streams)
        mutated[index] = mutate(rng, streams[index])
        parsed += exercise(build_msf(mutated))
    assert parsed > 30


def test_random_bytes_and_truncations():
    rng = random.Random(SEED)
    base = corpus()[0]
    for length in list(range(0, 200, 7)) + [4096, 4097, 8192, len(base) - 1]:
        exercise(base[:length])
    for _ in range(200):
        exercise(bytes(rng.randrange(256) for _ in range(rng.randint(0, 600))))


def test_corrupt_procedure_ends_cost_linear_work():
    """Every procedure's ``end`` points far past its scope: scopes stop at the next procedure, so the records
    the reader returns (and the work it does) stay linear in the number of symbols instead of quadratic."""
    count = 4000
    types = (TypeInfo("int", K.SIGNED, 4, "int"), TypeInfo("f", K.FUNCTION, target="int", params=("int",)))
    functions = tuple(Function(f"f{index}", 0x1000 + index % 0x800, 1, "f", param_names=("a",))
                      for index in range(count))
    streams = [stream or b"" for stream in read_msf(write_pdb(PdbModel(GUID, 1, 0x8664, SECTIONS, functions,
                                                                       types=types)).data).streams]
    module = bytearray(streams[STREAM_MODULE])
    position, patched = 4, 0
    while position + 4 <= len(module):
        length = int.from_bytes(module[position:position + 2], "little")
        if int.from_bytes(module[position + 2:position + 4], "little") in (cv.S_GPROC32, cv.S_LPROC32):
            module[position + 8:position + 12] = (0xFFFFFFF0).to_bytes(4, "little")
            patched += 1
        position += 2 + length
    assert patched == count
    streams[STREAM_MODULE] = bytes(module)
    pdb = read_pdb(build_msf(streams))
    procedures = pdb.procedures()
    symbols = len(pdb.dbi.modules[0].symbols)
    assert len(procedures) == count and sum(len(scope) for _, _, scope in procedures) < symbols
    assert all(item["params"] == [("a", "int")] for item in pdb.functions())
    references = pdb.procedure_refs()
    assert len(references) == count and all(reference["target"] is not None for reference in references)


# -- the work budget: a property harness over every query ------------------------------------------------------
#
# The amplifiers (tests/amplifiers.py) are files whose counts, offsets and shared streams ask a naive reader for
# work that grows with the square of their size, or by a large factor per byte.  The reader's one budget per file
# pays for the parse and every query, so the work it does, the items it returns and the text it produces must stay
# linear in the file's size.  Work is measured functionally, never with a clock: as the lines of the core
# package's code that run (sys.settrace), and as the size of everything the queries return.

CORE = os.path.dirname(os.path.abspath(reader_module.__file__))
#: A small budget (small fixed allowances; rates per byte a quarter of the defaults for steps and characters, half
#: for records; the type text's share keeps its own constants and is held to half of this): with it the work the
#: budget pays for is small enough to trace, and does not hide the part of the work that follows the file's size.
SMALL_BUDGET = {"BUDGET_STEPS": 4096, "BUDGET_STEPS_PER_BYTE": 0.5, "BUDGET_CHARS": 16384,
                "BUDGET_CHARS_PER_BYTE": 2, "BUDGET_RECORDS": 1024, "BUDGET_RECORDS_PER_BYTE": 0.25}
#: What the reader may do per byte of the file, and once per file, with the small budget: about twice the most
#: any amplifier needs.  The reader before the budget went far past these on most of these files (up to 300 lines
#: per byte, or work growing with the square of the size).
LINES_PER_BYTE, LINES = 40, 150_000
ITEMS_PER_BYTE, ITEMS = 4, 20_000
#: What one rendering may take past the budget (see ReadBudget): steps, characters, records.
SLACK = {"steps": reader_module.MAX_TYPE_TEXT_DEPTH + 2, "chars": reader_module.MAX_TYPE_TEXT_CHARS, "records": 0}


class LineCounter:
    """Counts the lines of the core package's code run inside the ``with`` block."""

    def __init__(self) -> None:
        self.lines = 0

    def __enter__(self) -> LineCounter:
        self.previous = sys.gettrace()
        sys.settrace(self._call)
        return self

    def __exit__(self, *exc_info: object) -> None:
        sys.settrace(self.previous)

    def _call(self, frame, event, arg):
        return self._line if os.path.dirname(frame.f_code.co_filename) == CORE else None

    def _line(self, frame, event, arg):
        if event == "line":
            self.lines += 1
        return self._line


def every_query(pdb) -> list:
    """Every public query of ``pdb``, asked about everything the file names (and a few things it does not)."""
    results = [pdb.procedures(), pdb.functions(), pdb.data(), pdb.typedefs(), pdb.procedure_refs()]
    names = {record.fields["name"] for record in pdb.tpi.records if record.kind in cv.TAG_LEAVES and record.fields}
    for name in sorted(names) + ["missing"]:
        results += [pdb.find_type(name), pdb.layout(name)]
    for index in list(range(pdb.tpi.index_begin, pdb.tpi.index_end + 2)) + [0, 0x74, 0x674, 0x7FFFFFFF]:
        results += [pdb.type_record(index), pdb.resolve(index), pdb.type_size(index), pdb.type_text(index),
                    pdb.field_list(index)]
    results += [pdb.rva(section, 0) for section in range(len(pdb.section_headers) + 2)]
    return results


def output_size(results: list) -> tuple[int, int]:
    """``(items, characters)``: the entries of every list, tuple and dict the results hold, and the length of the
    distinct strings among them."""
    items, chars, seen = 0, 0, set()
    stack = list(results)
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if id(value) not in seen:
                seen.add(id(value))
                chars += len(value)
        elif isinstance(value, dict):
            items += len(value)
            stack.extend(value.values())
        elif isinstance(value, (list, tuple)):
            items += len(value)
            stack.extend(value)
    return items, chars


def measure(data: bytes) -> tuple[int, int, int, ReadBudget | None]:
    """Parse ``data`` and ask every query (only :class:`ParseError` may stop it): lines run, items and characters
    returned, and the file's budget (``None`` when the parse refused the file)."""
    pdb, results = None, []
    with LineCounter() as counter:
        try:
            pdb = read_pdb(data)
        except ParseError as exc:
            assert not exc.internal, f"internal parser error: {exc}"
        if pdb is not None:
            results = every_query(pdb)
    items, chars = output_size(results)
    return counter.lines, items, chars, None if pdb is None else pdb.budget


def check_budget(budget: ReadBudget, size: int) -> None:
    """The budget's allowance follows its formula, and nothing paid more than it (type text: one rendering more)."""
    for kind in ReadBudget.KINDS:
        prefix = f"BUDGET_{kind.upper()}"
        expected = getattr(reader_module, prefix) + getattr(reader_module, f"{prefix}_PER_BYTE") * size
        assert budget.allowance[kind] == int(min(expected, getattr(reader_module, f"{prefix}_CEILING")))
        assert 0 <= budget.used[kind] <= budget.allowance[kind] + SLACK[kind], (kind, budget)


@pytest.mark.parametrize("name", sorted(AMPLIFIERS))
def test_reader_work_stays_linear_in_the_file_size(name, monkeypatch):
    for constant, value in SMALL_BUDGET.items():
        monkeypatch.setattr(reader_module, constant, value)
    sizes, lines = [], []
    for scale in (1, 2, 3):
        data = AMPLIFIERS[name](scale)
        count, items, chars, budget = measure(data)
        assert count <= LINES_PER_BYTE * len(data) + LINES, (scale, count, len(data))
        assert items <= ITEMS_PER_BYTE * len(data) + ITEMS, (scale, items, len(data))
        if budget is not None:
            check_budget(budget, len(data))
            # Text is either the file's own names or type text the budget paid for.
            assert chars <= len(data) + budget.allowance["chars"] + SLACK["chars"]
        sizes.append(len(data))
        lines.append(count)
    # Each step of scale adds as much to the file; the work it adds per byte must not grow (quadratic work would
    # add 5/3 as much in the second step as in the first).
    first = (lines[1] - lines[0]) / (sizes[1] - sizes[0])
    second = (lines[2] - lines[1]) / (sizes[2] - sizes[1])
    assert second <= 1.3 * first + 1, (lines, sizes)


@pytest.mark.parametrize("name", sorted(AMPLIFIERS))
def test_the_default_budget_holds_on_every_amplifier(name):
    """The shipped constants: every amplifier parses or is refused with ParseError, every query keeps to the
    budget's allowance, and what the queries return stays linear in the file's size."""
    data = AMPLIFIERS[name](2)
    try:
        pdb = read_pdb(data)
    except ParseError as exc:
        assert not exc.internal and ("safety budget" in str(exc) or "gives stream" in str(exc)), exc
        return
    items, chars = output_size(every_query(pdb))
    check_budget(pdb.budget, len(data))
    assert items <= pdb.budget.allowance["records"] * 8 + pdb.budget.allowance["steps"]
    assert chars <= len(data) + pdb.budget.allowance["chars"] + SLACK["chars"]
    used = dict(pdb.budget.used)
    assert output_size(every_query(pdb)) == (items, chars)  # asking again gives the same answers...
    assert pdb.budget.used == used  # ...and costs nothing more


def test_reader_work_has_a_ceiling(monkeypatch):
    """With small ceilings, files of every size get the same allowance: the queries' work stops growing with the
    file (only the parse, which reads each byte a bounded number of times, still does)."""
    ceilings = {"steps": 4096, "chars": 16384, "records": 2048}
    for constant, value in {**SMALL_BUDGET, "BUDGET_STEPS": 256, "BUDGET_CHARS": 1024, "BUDGET_RECORDS": 64,
                            "BUDGET_STEPS_CEILING": ceilings["steps"], "BUDGET_CHARS_CEILING": ceilings["chars"],
                            "BUDGET_RECORDS_CEILING": ceilings["records"]}.items():
        monkeypatch.setattr(reader_module, constant, value)
    for name in ("procedure_graph", "shared_field_list", "many_heavy_types"):
        work = []
        for scale in (2, 4):
            pdb = read_pdb(AMPLIFIERS[name](scale))
            assert pdb.budget.allowance == ceilings
            names = sorted({record.fields["name"] for record in pdb.tpi.records
                            if record.kind in cv.TAG_LEAVES and record.fields})[:20]
            with LineCounter() as counter:
                pdb.procedures(), pdb.functions(), pdb.data(), pdb.typedefs(), pdb.procedure_refs()
                for item in names:
                    pdb.layout(item)
                for index in range(pdb.tpi.index_begin, pdb.tpi.index_begin + 40):
                    pdb.type_text(index)
            assert all(pdb.budget.used[kind] <= ceilings[kind] + SLACK[kind] for kind in ReadBudget.KINDS)
            work.append(counter.lines)
        assert work[1] <= 1.1 * work[0] + 10_000, (name, work)


def test_budget_allowances_are_linear_with_a_ceiling():
    for size in (0, 1, 4096, 1 << 20, 1 << 24, 1 << 40):
        budget = ReadBudget(size)
        check_budget(budget, size)
        assert budget.allowance["chars"] <= reader_module.BUDGET_CHARS + 8 * size  # 8 characters per byte at most
    huge = ReadBudget(1 << 40).allowance
    assert huge == {"steps": reader_module.BUDGET_STEPS_CEILING, "chars": reader_module.BUDGET_CHARS_CEILING,
                    "records": reader_module.BUDGET_RECORDS_CEILING}
    assert ReadBudget(-5).allowance == ReadBudget(0).allowance
