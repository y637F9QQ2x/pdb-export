"""The type stream (TPI): CodeView type records for the model's type graph, and their hash stream.

:class:`TypeTable` collects records, numbers them from 0x1000 in the order
they are added (every record refers only to records added before it) and
merges identical ones.  :func:`lower_types` turns the model's type graph into
records under one rule: a named structure, class, union or enumeration is
never nested inside another type.  Every position inside a type (member, base
class, array element, pointer target, function parameter, function return
type, and the typedefs and ``const``/``volatile`` modifiers on the way to one
of those) refers to its *forward reference* (a record without members), and
its full definition is a separate record, written once and always from depth
0, that a debugger finds by name through the hash stream.  That keeps the
graph acyclic and the nesting shallow: a chain of named types is never cut at
:data:`MAX_TYPE_DEPTH`, however long it is and whichever positions link it.
Only anonymous types, which have no name to be found by, are described in
place and count as nesting.

What a type described in place becomes depends on the type alone, never on
the path that asked for it or on the order the symbols are lowered in, so it
is described once and shared by every place that names it.  The types
described in place form a graph (typedefs, modifiers, pointers, arrays,
function types and anonymous structures, unions and enumerations; a named
type ends every path).  A pointer to a type of its own cycle in that graph
is ``void *`` (``struct { T *next; }`` named ``T`` by a typedef), and in a
cycle with no pointer on it (typedefs naming each other) every type of the
cycle is no type inside the others.  A type's *height* is how many levels its
description nests below it, found from the bottom up: a type whose height is
:data:`MAX_TYPE_DEPTH` is no type inside another one (a pointer to it is
``void *``), so its holder starts again from height 0 above the cut.  No
description nests deeper than :data:`MAX_TYPE_DEPTH` levels, every type is
cut only where that limit is reached, and the same way wherever it is named.
The cycles and the heights come from the graph's strongly connected
components, found once and without recursion.

The hash stream holds one value per record (the name hash of a user-defined
type's definition, a CRC-32 of the record otherwise, modulo
:data:`NUM_HASH_BUCKETS`) and an index of record offsets every 8 KiB, as the
LLVM project's PDB writer does.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable

from . import codeview as cv
from .errors import ExportError
from .hashing import hash_buffer_v8, hash_v1
from .models import AGGREGATE_KINDS, PdbModel, TypeInfo, TypeKind

__all__ = [
    "MAX_FIELDLIST_BYTES",
    "MAX_TPI_BYTES",
    "NUM_HASH_BUCKETS",
    "TPI_HEADER_SIZE",
    "TPI_VERSION_V80",
    "LoweringStats",
    "TypeTable",
    "lower_types",
    "record_hash",
]

TPI_VERSION_V80 = 20040203
TPI_HEADER_SIZE = 56
#: ``NumHashBuckets`` in the TPI header (LLVM ``MaxTpiHashBuckets - 1``).
NUM_HASH_BUCKETS = 0x3FFFF
#: Largest field-list record (prefix included) before the list continues in another record via ``LF_INDEX``.
MAX_FIELDLIST_BYTES = cv.MAX_RECORD_LENGTH
_INDEX_ENTRY_SIZE = 8
#: Largest type stream accepted (the PDB's streams hold 32-bit sizes).
MAX_TPI_BYTES = 1 << 30
#: Deepest nesting of types described in place (anonymous types, pointers, arrays, modifiers, function types and
#: typedef chains); a named structure, class, union or enumeration is never nested, so it never counts.  A type
#: whose description would nest deeper is not described (see the module documentation).
MAX_TYPE_DEPTH = 64
#: Longest name written into a type record.
MAX_RECORD_NAME = 4000
#: Hexadecimal digits of the digest that ends a shortened structure, union or enumeration name.
NAME_DIGEST_DIGITS = 16
_OFFSET_INTERVAL = 8 * 1024
_INVALID_STREAM = 0xFFFF

_CALLING_CONVENTIONS = MappingProxyType({
    "cdecl": cv.CALL_NEAR_C, "stdcall": cv.CALL_NEAR_STD, "fastcall": cv.CALL_NEAR_FAST,
    "thiscall": cv.CALL_THISCALL, "vectorcall": cv.CALL_NEAR_VECTOR,
})
_FLOATS = MappingProxyType({2: cv.T_REAL16, 4: cv.T_REAL32, 8: cv.T_REAL64, 10: cv.T_REAL80, 16: cv.T_REAL128})
_BOOLS = MappingProxyType({1: cv.T_BOOL08, 2: cv.T_BOOL16, 4: cv.T_BOOL32, 8: cv.T_BOOL64})
_SIGNED = MappingProxyType({1: cv.T_CHAR, 2: cv.T_SHORT, 4: cv.T_INT4, 8: cv.T_QUAD, 16: cv.T_OCT})
_UNSIGNED = MappingProxyType({1: cv.T_UCHAR, 2: cv.T_USHORT, 4: cv.T_UINT4, 8: cv.T_UQUAD, 16: cv.T_UOCT})


def _anonymous_name(name: bytes) -> bool:
    """The reference implementation's ``fUDTAnon``."""
    return name in (b"<unnamed-tag>", b"__unnamed") or name.endswith((b"::<unnamed-tag>", b"::__unnamed"))


def record_hash(kind: int, record: bytes, name: bytes | None, properties: int,
                unique_name: bytes | None = None) -> int:
    """Hash of one type record before the modulo (LLVM ``hashTypeRecord``).

    A structure, class, union or enumeration definition hashes as its name
    (``name``: the record's name bytes without the NUL), or as its unique
    (decorated) name when it is scoped; a forward reference, an anonymous
    type with a unique name and every other record hash as the CRC of the
    whole record.
    """
    if kind in cv.TAG_LEAVES and name is not None and not properties & cv.PROP_FWDREF:
        has_unique = bool(properties & cv.PROP_HAS_UNIQUE_NAME)
        anonymous = has_unique and _anonymous_name(name)
        if not properties & cv.PROP_SCOPED and not anonymous:
            return hash_v1(name)
        if has_unique and not anonymous and unique_name is not None:
            return hash_v1(unique_name)
    return hash_buffer_v8(record)


class TypeTable:
    """Type records numbered from 0x1000 in insertion order; identical records share one index."""

    def __init__(self) -> None:
        self.records: list[bytes] = []
        self.hashes: list[int] = []
        self._indices: dict[bytes, int] = {}
        self._size = 0

    def __len__(self) -> int:
        return len(self.records)

    @property
    def end(self) -> int:
        """One past the last type index (``TypeIndexEnd``)."""
        return cv.FIRST_TYPE_INDEX + len(self.records)

    def add(self, kind: int, payload: bytes, *, name: bytes | None = None, properties: int = 0) -> int:
        """Add one record (or find an identical one); return its type index.

        ``name`` (the record's name bytes) and ``properties`` feed the record's hash (:func:`record_hash`).
        """
        record = cv.frame_type(kind, payload)
        known = self._indices.get(record)
        if known is not None:
            return known
        if self._size + len(record) > MAX_TPI_BYTES:
            raise ExportError(f"the type records exceed {MAX_TPI_BYTES} bytes")
        index = self.end
        self.records.append(record)
        self.hashes.append(record_hash(kind, record, name, properties))
        self._indices[record] = index
        self._size += len(record)
        return index

    def add_fieldlist(self, items: list[bytes]) -> int:
        """Add a field list made of padded sub-records, continued through ``LF_INDEX`` when it is too long.

        The segments are added last first, so each one refers to the
        continuation that was added before it; the returned index is the
        first segment's.
        """
        segments: list[list[bytes]] = [[]]
        used = 4  # record length and kind
        limit = MAX_FIELDLIST_BYTES - _INDEX_ENTRY_SIZE
        for item in items:
            if used + len(item) > limit and segments[-1]:
                segments.append([])
                used = 4
            segments[-1].append(item)
            used += len(item)
        following: int | None = None
        for segment in reversed(segments):
            payload = b"".join(segment)
            if following is not None:
                payload += cv.LF_INDEX.to_bytes(2, "little") + bytes(2) + following.to_bytes(4, "little")
            following = self.add(cv.LF_FIELDLIST, payload)
        assert following is not None
        return following

    @property
    def record_bytes(self) -> int:
        return self._size

    def stream(self, hash_stream_index: int | None) -> bytes:
        """The TPI (or IPI) stream: header and records; the header names the hash stream when there is one."""
        hashed = hash_stream_index is not None and bool(self.records)
        value_length = 4 * len(self.records) if hashed else 0
        offsets_length = _INDEX_ENTRY_SIZE * len(self._offset_index()) if hashed else 0
        fields = [
            TPI_VERSION_V80, TPI_HEADER_SIZE, cv.FIRST_TYPE_INDEX, self.end, self._size,
        ]
        header = b"".join(value.to_bytes(4, "little") for value in fields)
        header += (hash_stream_index if hashed else _INVALID_STREAM).to_bytes(2, "little")
        header += _INVALID_STREAM.to_bytes(2, "little")
        header += (4).to_bytes(4, "little") + NUM_HASH_BUCKETS.to_bytes(4, "little")
        # Hash values at offset 0, then the (empty) adjustment table, then the index offsets.
        header += (0).to_bytes(4, "little") + value_length.to_bytes(4, "little")
        header += value_length.to_bytes(4, "little") + offsets_length.to_bytes(4, "little")
        header += value_length.to_bytes(4, "little") + (0).to_bytes(4, "little")
        return header + b"".join(self.records)

    def _offset_index(self) -> list[tuple[int, int]]:
        """``(type index, offset)`` of the first record and of each record that crosses an 8 KiB boundary."""
        entries = []
        total = 0
        for position, record in enumerate(self.records):
            grown = total + len(record)
            if not position or grown // _OFFSET_INTERVAL > total // _OFFSET_INTERVAL:
                entries.append((cv.FIRST_TYPE_INDEX + position, total))
            total = grown
        return entries

    def hash_stream(self) -> bytes:
        """The hash stream: one hash per record (modulo the bucket count), then the offset index."""
        values = b"".join((value % NUM_HASH_BUCKETS).to_bytes(4, "little") for value in self.hashes)
        offsets = b"".join(index.to_bytes(4, "little") + offset.to_bytes(4, "little")
                           for index, offset in self._offset_index())
        return values + offsets


@dataclass
class LoweringStats:
    """What the lowering could not describe exactly (all counts, reported to the user)."""

    unresolved: int = 0
    #: Types the depth limit left out of the types that hold them (each counted once, however many hold it).
    too_deep: int = 0
    #: Cycles of types described in place that had to be broken (each counted once, however often it is reached).
    cycles: int = 0
    unsupported: int = 0
    names_cut: int = 0


class _Lowering:
    """Turns :class:`TypeInfo` nodes into type indices, adding records to a :class:`TypeTable`."""

    def __init__(self, model: PdbModel, table: TypeTable, define: bool, stats: LoweringStats) -> None:
        self.model = model
        self.table = table
        self.define = define
        self.stats = stats
        self.pointer_size = model.pointer_size
        self.cache: dict[tuple[str, bool], int] = {}
        self.forward: dict[str, int] = {}
        #: Per type described in place (:meth:`_analyse`): its strongly connected component in the graph of
        #: types described in place (``cycle``), its component once the pointers to their own component are left
        #: out (``component``, a cycle with no pointer on it), and its height, the most levels its description
        #: nests below it (at most :data:`MAX_TYPE_DEPTH`: see the module documentation).
        self.cycle: dict[str, int] = {}
        self.component: dict[str, int] = {}
        self.height: dict[str, int] = {}
        #: The component of the type being described (``None`` at the top and inside a named type's definition).
        self.current: int | None = None
        self.broken_cycles: set[tuple[str, int]] = set()
        self.too_deep: set[str] = set()

    def name(self, text: str) -> bytes:
        """``text`` as a record name (NUL-terminated, cut to :data:`MAX_RECORD_NAME` bytes)."""
        encoded, cut = cv.encode_name(text, MAX_RECORD_NAME)
        if cut:
            self.stats.names_cut += 1
        return encoded

    def type_name(self, info: TypeInfo) -> bytes:
        """The name of a structure's, union's or enumeration's records (its forward reference and definition).

        Debuggers find a definition by this name, so a name cut to
        :data:`MAX_RECORD_NAME` bytes ends in ``#`` and a digest of the whole
        name: two long names that share their first bytes stay two types.
        """
        text = info.name or info.key
        encoded, cut = cv.encode_name(text, MAX_RECORD_NAME)
        if not cut:
            return encoded
        self.stats.names_cut += 1
        digest = "#" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:NAME_DIGEST_DIGITS]
        prefix, _ = cv.encode_name(text, MAX_RECORD_NAME - len(digest))
        return prefix[:-1] + digest.encode("ascii") + b"\x00"

    # -- entry points ---------------------------------------------------------------------------------

    def index(self, key: str | None, depth: int = 0, *, reference: bool = False) -> int:
        """Type index of ``key`` (``None`` is ``void``).

        ``reference`` marks a position inside another type: a member, base
        class, array element, pointer target, function parameter or return
        type, and every typedef and modifier on the way to one of them.  A
        named structure, class, union or enumeration there is always its
        forward reference.  Without ``reference`` (a symbol's own type, a
        typedef record's, and what a typedef or modifier at that level passes
        through to) it is its definition, which :meth:`_define` lowers from
        depth 0 whatever path asked for it.  Either way a named type never
        recurses, so it is never cut.

        Every other type is described in place.  ``depth`` 0 asks for it at
        the top (a symbol's own type); any other depth is a position inside a
        type, where a type of the asking type's cycle, or one whose height is
        :data:`MAX_TYPE_DEPTH`, is no type.  Both are decided from the graph
        (:meth:`_analyse`), so the index depends only on the type,
        ``reference`` and whether it is at the top, never on the path or on
        the order of the requests, and every description is kept and reused.
        """
        if key is None:
            return cv.T_VOID
        info = self.model.type(key)
        if info is None:
            self.stats.unresolved += 1
            return cv.T_NOTYPE
        cached = self.cache.get((key, reference))
        if info.kind in _TAG_KINDS and not info.anonymous:
            if cached is None:
                if reference or not self.define or info.declaration:
                    cached = self.forward_reference(info)
                else:
                    cached = self._define(info)
                self.cache[(key, reference)] = cached
            return cached
        component = self.component.get(key)
        if component is None:
            self._analyse(key)
            component = self.component[key]
        if component == self.current:  # a link inside a cycle with no pointer on it: broken here
            self._break_cycle("component", component)
            return cv.T_NOTYPE
        if depth and self.height[key] >= MAX_TYPE_DEPTH:  # inside a type, it would nest too deep: cut here
            if key not in self.too_deep:
                self.too_deep.add(key)
                self.stats.too_deep += 1
            return cv.T_NOTYPE
        if cached is None:
            outer, self.current = self.current, component
            try:
                cached = self._lower(info, depth, reference)
            finally:
                self.current = outer
            self.cache[(key, reference)] = cached
        return cached

    def _define(self, info: TypeInfo) -> int:
        """The definition of a named structure, class, union or enumeration, lowered from depth 0.

        Only a symbol's own type asks for a definition (directly, or through
        the typedefs and modifiers on its way); every position inside a type
        asks for a forward reference.  So nothing inside the definition asks
        for another one (or for this one again), and the type the asking path
        is passing through is set aside while it is written: the definition is
        the same whichever path asked for it first, at whatever depth.
        """
        outer, self.current = self.current, None
        try:
            return self._lower(info, 0, False)
        finally:
            self.current = outer

    def forward_reference(self, info: TypeInfo) -> int:
        """The member-less record (``fwdref``) of a structure, class, union or enumeration."""
        known = self.forward.get(info.key)
        if known is not None:
            return known
        name = self.type_name(info)
        properties = cv.PROP_FWDREF.to_bytes(2, "little")
        if info.kind is TypeKind.ENUM:
            payload = bytes(2) + properties + self._underlying(info).to_bytes(4, "little") + bytes(4) + name
        elif info.kind is TypeKind.UNION:
            payload = bytes(2) + properties + bytes(4) + cv.encode_numeric(0) + name
        else:
            payload = bytes(2) + properties + bytes(12) + cv.encode_numeric(0) + name
        index = self.table.add(_TAG_LEAVES[info.kind], payload, name=name[:-1], properties=cv.PROP_FWDREF)
        self.forward[info.key] = index
        return index

    # -- the graph of types described in place -------------------------------------------------------

    def _break_cycle(self, kind: str, identity: int) -> None:
        """Count a cycle broken (each once, however often it is broken)."""
        if (kind, identity) not in self.broken_cycles:
            self.broken_cycles.add((kind, identity))
            self.stats.cycles += 1

    def _kept_links(self, key: str) -> list[str]:
        """:meth:`_links`, without a pointer's link to a type of its own cycle (that pointer is ``void *``)."""
        links = self._links(key)
        info = self.model.type(key)
        if info is not None and info.kind is TypeKind.POINTER:
            links = [child for child in links if self.cycle[child] != self.cycle[key]]
        return links

    def _described_in_place(self, key: str | None) -> bool:
        """Whether ``key`` names a type described in place (known, and not a named structure, union or enum)."""
        info = self.model.type(key)
        return info is not None and not (info.kind in _TAG_KINDS and not info.anonymous)

    def _links(self, key: str) -> list[str]:
        """The types described in place that describing ``key`` asks for (what :meth:`_lower` passes to index)."""
        info = self.model.type(key)
        assert info is not None
        if info.kind in (TypeKind.TYPEDEF, TypeKind.POINTER, TypeKind.MODIFIER, TypeKind.ARRAY):
            keys: tuple[str | None, ...] = (info.target,)
        elif info.kind is TypeKind.FUNCTION:
            keys = (info.target, *info.params)
        elif info.kind in AGGREGATE_KINDS:
            keys = tuple(member.type_key for member in info.members)
        else:
            keys = ()  # basic types and enumerations ask for no other type
        return [item for item in keys if item is not None and self._described_in_place(item)]

    def _analyse(self, root: str) -> None:
        """Give every type described in place that ``root`` reaches its cycle, component and height.

        The cycles are the strongly connected components of the graph; the
        components those of the graph without the pointers' links to their own
        cycle, where every cycle left has no pointer on it.  Components are
        completed after every component they reach, so a height (one more than
        the highest type reached through a kept link that leaves the component
        and is not cut, 0 when there is none) is known for all of them by then.  Types analysed
        before are complete already and are not visited again: the work is
        linear in the size of the graph, however many types ask.
        """
        self._components(root, self._links, self.cycle)
        for members in self._components(root, self._kept_links, self.component):
            identity = self.component[members[0]]
            for member in members:
                self.height[member] = max((self.height[child] + 1 for child in self._kept_links(member)
                                           if self.component[child] != identity
                                           and self.height[child] < MAX_TYPE_DEPTH), default=0)

    @staticmethod
    def _components(root: str, links: Callable[[str], list[str]], component: dict[str, int]) -> list[list[str]]:
        """Tarjan's algorithm, without recursion, from ``root`` over the types not in ``component`` yet.

        Each strongly connected component found gets a new number in
        ``component``; they are returned in the order they were completed
        (every component after those it reaches).
        """
        if root in component:
            return []
        order: dict[str, int] = {root: 0}
        low: dict[str, int] = {root: 0}
        stack: list[str] = [root]
        work = [(root, iter(links(root)))]
        found: list[list[str]] = []
        while work:
            node, pending = work[-1]
            for child in pending:
                if child in component:
                    continue  # in a component completed earlier
                if child not in order:
                    order[child] = low[child] = len(order)
                    stack.append(child)
                    work.append((child, iter(links(child))))
                    break
                low[node] = min(low[node], order[child])  # seen and in no component yet: still on the stack
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] != order[node]:
                    continue
                identity = len(component)  # unique: more types have a component after each one
                members = []
                while True:
                    member = stack.pop()
                    members.append(member)
                    component[member] = identity
                    if member == node:
                        break
                found.append(members)
        return found

    # -- one type -------------------------------------------------------------------------------------

    def _lower(self, info: TypeInfo, depth: int, reference: bool) -> int:
        kind = info.kind
        if kind is TypeKind.TYPEDEF:
            return self.index(info.target, depth + 1, reference=reference)
        if kind is TypeKind.POINTER:
            return self._pointer(info, depth)
        if kind is TypeKind.MODIFIER:
            target = self.index(info.target, depth + 1, reference=reference)
            attributes = (cv.MOD_CONST if info.const else 0) | (cv.MOD_VOLATILE if info.volatile else 0)
            return self.table.add(cv.LF_MODIFIER, target.to_bytes(4, "little") + attributes.to_bytes(2, "little"))
        if kind is TypeKind.ARRAY:
            return self._array(self.index(info.target, depth + 1, reference=True), info.size)
        if kind is TypeKind.FUNCTION:
            return self._function(info, depth)
        if kind is TypeKind.ENUM:
            return self._enum(info)
        if kind in AGGREGATE_KINDS:
            return self._aggregate(info, depth)
        return self._basic(info)

    def _basic(self, info: TypeInfo) -> int:
        kind, size, spelling = info.kind, info.size, (info.name or "").lower()
        if kind is TypeKind.VOID:
            return cv.T_VOID
        if kind is TypeKind.CHAR and size == 1:
            return cv.T_RCHAR
        if kind is TypeKind.WCHAR:
            simple = _WIDE_CHARS.get(size)
            if size == 2 and "char16" in spelling:
                simple = cv.T_CHAR16
        elif kind is TypeKind.BOOL:
            simple = _BOOLS.get(size)
        elif kind is TypeKind.FLOAT:
            simple = _FLOATS.get(size)
        else:
            signed = kind is not TypeKind.UNSIGNED
            simple = (_SIGNED if signed else _UNSIGNED).get(size)
            if size == 4 and "long" in spelling and "long long" not in spelling:
                simple = cv.T_LONG if signed else cv.T_ULONG
        if simple is not None:
            return simple
        self.stats.unsupported += 1
        return self._array(cv.T_UCHAR, size)  # no basic type of this size: describe its bytes

    def _pointer(self, info: TypeInfo, depth: int) -> int:
        cycle = self.cycle[info.key]
        if self.cycle.get(info.target) == cycle:
            self._break_cycle("cycle", cycle)
            target = cv.T_VOID  # a pointer to a type of its own cycle is void *
        else:
            target = self.index(info.target, depth + 1, reference=True)
        if target == cv.T_NOTYPE:
            target = cv.T_VOID  # a pointer to something that cannot be described is described as void *
        size = info.size if info.size else self.pointer_size
        if size == self.pointer_size and target < cv.FIRST_TYPE_INDEX and not target >> 8:
            return ((cv.MODE_NEAR64 if size == 8 else cv.MODE_NEAR32) << 8) | target
        attributes = (cv.PTR_64 if size == 8 else cv.PTR_NEAR32) | (min(size, 0x3F) << 13)
        return self.table.add(cv.LF_POINTER, target.to_bytes(4, "little") + attributes.to_bytes(4, "little"))

    def _array(self, element: int, size: int) -> int:
        index_type = cv.T_UQUAD if self.pointer_size == 8 else cv.T_ULONG
        payload = (element.to_bytes(4, "little") + index_type.to_bytes(4, "little") + cv.encode_numeric(size)
                   + b"\x00")
        return self.table.add(cv.LF_ARRAY, payload)

    def _function(self, info: TypeInfo, depth: int) -> int:
        # The return type and the parameters are positions inside the function type: a named structure, class,
        # union or enumeration taken or returned by value is its forward reference, never a nested definition.
        returns = self.index(info.target, depth + 1, reference=True)
        arguments = []
        for parameter in info.params:
            argument = self.index(parameter, depth + 1, reference=True)
            if argument != cv.T_VOID:  # a "(void)" parameter list has no parameters
                arguments.append(argument)
        if info.variadic:
            arguments.append(cv.T_NOTYPE)  # MSVC marks "..." with a trailing T_NOTYPE argument
        arglist = self.table.add(cv.LF_ARGLIST, len(arguments).to_bytes(4, "little")
                                 + b"".join(argument.to_bytes(4, "little") for argument in arguments))
        convention = _CALLING_CONVENTIONS.get(info.calling_convention or "", cv.CALL_NEAR_C)
        payload = (returns.to_bytes(4, "little") + bytes((convention, 0)) + len(arguments).to_bytes(2, "little")
                   + arglist.to_bytes(4, "little"))
        return self.table.add(cv.LF_PROCEDURE, payload)

    def _underlying(self, info: TypeInfo) -> int:
        """An enumeration's underlying integer type (through typedefs), or a signed integer of its size."""
        target = self._through_typedefs(info.target)
        if target is not None and target.kind in _INTEGER_KINDS:
            simple = self._basic(target)
            if simple < cv.FIRST_TYPE_INDEX:
                return simple
        return _SIGNED.get(info.size, cv.T_INT4)

    def _through_typedefs(self, key: str | None) -> TypeInfo | None:
        """The type ``key`` names through typedefs, ``const`` and ``volatile`` (``None``: unknown or a cycle)."""
        for _ in range(MAX_TYPE_DEPTH):
            info = self.model.type(key)
            if info is None or info.kind not in (TypeKind.TYPEDEF, TypeKind.MODIFIER):
                return info
            key = info.target
        return None

    def _storage_bits(self, key: str) -> int | None:
        """Size in bits of a bit-field's storage unit (its type, through typedefs and modifiers), if known."""
        info = self._through_typedefs(key)
        return info.size * 8 if info is not None and info.size else None

    def _enum(self, info: TypeInfo) -> int:
        """An enumeration's definition: a named one's (from :meth:`_define`) or an anonymous one's, in place."""
        items = []
        for enumerator in info.enumerators:
            sub = (cv.LF_ENUMERATE.to_bytes(2, "little") + cv.ACCESS_PUBLIC.to_bytes(2, "little")
                   + cv.encode_numeric(enumerator.value) + self.name(enumerator.name))
            items.append(cv.pad_leaf(sub))
        fields = self.table.add_fieldlist(items)
        name = self.type_name(info)
        payload = (len(items).to_bytes(2, "little") + bytes(2) + self._underlying(info).to_bytes(4, "little")
                   + fields.to_bytes(4, "little") + name)
        return self.table.add(cv.LF_ENUM, payload, name=name[:-1])

    def _aggregate(self, info: TypeInfo, depth: int) -> int:
        items = []
        for member in info.members:
            # A member or base class is a position inside this type: a named structure, class, union or
            # enumeration held by value is its forward reference, as a pointer target is (see index()).
            member_type = self.index(member.type_key, depth + 1, reference=True)
            if member.base_class:
                sub = (cv.LF_BCLASS.to_bytes(2, "little") + cv.ACCESS_PUBLIC.to_bytes(2, "little")
                       + member_type.to_bytes(4, "little") + cv.encode_numeric(member.offset))
                items.append(cv.pad_leaf(sub))
                continue
            if member.bit_size:
                bits = self._storage_bits(member.type_key)
                if bits is not None and member.bit_position + member.bit_size > bits:
                    # The bits run past the storage unit: describing them would make debuggers read the wrong
                    # bits, so the member is written as its whole (declared) type and counted.
                    self.stats.unsupported += 1
                else:
                    member_type = self.table.add(cv.LF_BITFIELD, member_type.to_bytes(4, "little") + bytes(
                        (member.bit_size, member.bit_position)))
            sub = (cv.LF_MEMBER.to_bytes(2, "little") + cv.ACCESS_PUBLIC.to_bytes(2, "little")
                   + member_type.to_bytes(4, "little") + cv.encode_numeric(member.offset)
                   + self.name(member.name or "_"))
            items.append(cv.pad_leaf(sub))
        fields = self.table.add_fieldlist(items)
        properties = cv.PROP_PACKED if info.packed else 0
        head = len(items).to_bytes(2, "little") + properties.to_bytes(2, "little") + fields.to_bytes(4, "little")
        name = self.type_name(info)
        if info.kind is not TypeKind.UNION:
            head += bytes(8)  # no derivation list, no virtual-function table shape
        payload = head + cv.encode_numeric(info.size) + name
        return self.table.add(_TAG_LEAVES[info.kind], payload, name=name[:-1], properties=properties)


_TAG_LEAVES = MappingProxyType({TypeKind.STRUCT: cv.LF_STRUCTURE, TypeKind.CLASS: cv.LF_CLASS,
                                TypeKind.UNION: cv.LF_UNION, TypeKind.ENUM: cv.LF_ENUM})
#: Kinds a debugger finds by name: when named, never nested (forward reference inside other types).
_TAG_KINDS = frozenset(_TAG_LEAVES)
_WIDE_CHARS = MappingProxyType({1: cv.T_CHAR8, 2: cv.T_WCHAR, 4: cv.T_CHAR32})
_INTEGER_KINDS = frozenset({TypeKind.SIGNED, TypeKind.UNSIGNED, TypeKind.CHAR, TypeKind.BOOL, TypeKind.WCHAR})


@dataclass
class LoweredTypes:
    """The type indices the symbols refer to and the typedef names (``S_UDT``) to write.

    ``function_params`` holds, per function type key, the type index of each
    parameter (without the ``...`` of a variadic function).
    """

    function_types: dict[str, int]
    function_params: dict[str, list[int]]
    data_types: dict[str, int]
    udts: list[tuple[str, int]]
    stats: LoweringStats


def lower_types(model: PdbModel, table: TypeTable, *, define: bool,
                progress: Callable[[str], None] | None = None) -> LoweredTypes:
    """Add the records the model's symbols (and, with ``define``, all its named types) need to ``table``.

    With ``define`` every named structure, class, union and enumeration gets
    its full definition and every named type a typedef entry (``S_UDT``);
    otherwise structures, classes, unions and enumerations are only named
    (forward references).  ``progress`` (optional) is called every
    :data:`~.codeview.PROGRESS_EVERY` items and may raise to stop.
    """

    def step(text: str, index: int) -> None:
        if progress is not None and index % cv.PROGRESS_EVERY == 0:
            progress(text)

    stats = LoweringStats()
    lowering = _Lowering(model, table, define, stats)
    function_types: dict[str, int] = {}
    function_params: dict[str, list[int]] = {}
    data_types: dict[str, int] = {}
    udts: list[tuple[str, int]] = []
    for position, function in enumerate(model.functions):
        step("describing the function types", position)
        key = function.type_key
        if key is not None and key not in function_types:
            info = model.type(key)
            if info is None or info.kind is not TypeKind.FUNCTION:
                stats.unresolved += 1
                function_types[key] = cv.T_NOTYPE
                continue
            function_types[key] = lowering.index(key)
            params = [lowering.index(parameter, 1) for parameter in info.params]
            function_params[key] = [index for index in params if index != cv.T_VOID]
    for position, symbol in enumerate(model.data):
        step("describing the variable types", position)
        key = symbol.type_key
        if key is not None and key not in data_types:
            data_types[key] = lowering.index(key)
    if define:
        seen: set[tuple[str, int]] = set()
        for position, info in enumerate(model.types):
            step("describing the named types", position)
            if info.kind not in _UDT_KINDS or info.anonymous or info.declaration or info.name is None:
                continue
            index = lowering.index(info.key)
            if index != cv.T_NOTYPE and (info.name, index) not in seen:
                seen.add((info.name, index))
                udts.append((info.name, index))
    return LoweredTypes(function_types, function_params, data_types, udts, stats)


_UDT_KINDS = frozenset({TypeKind.STRUCT, TypeKind.CLASS, TypeKind.UNION, TypeKind.ENUM, TypeKind.TYPEDEF})
