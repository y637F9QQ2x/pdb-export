"""Pure-Python core of PDB Export (standard library only, no Binary Ninja imports).

The analysed image's identity: :func:`read_pe_identity` and
:func:`read_pe_image` (machine, CodeView GUID, age and PDB path, image base
and section headers).  The writer: :class:`PdbModel` (functions, data,
types, sections) and :func:`write_pdb`, which lays out an MSF 7.0 PDB with a
matched info stream, a CodeView type stream, the DBI stream, one module's
procedure records and the global and public symbol hash streams.  The
reader: :func:`read_pdb`, a bounds-checked parser of the same format used to
verify every PDB the writer produces.
"""

from __future__ import annotations

from .byte_reader import Budget, ByteReader
from .errors import ExportError, ParseError, PdbExportError
from .identity import CodeViewInfo, PeIdentity, PeImage, PeSection, read_pe_identity, read_pe_image
from .models import DataSymbol, Enumerator, ExportLevel, Function, Member, PdbModel, Section, TypeInfo, TypeKind
from .reader import PdbFile, read_pdb
from .writer import WriteResult, WriteStats, write_pdb

__all__ = [
    "Budget",
    "ByteReader",
    "CodeViewInfo",
    "DataSymbol",
    "Enumerator",
    "ExportError",
    "ExportLevel",
    "Function",
    "Member",
    "ParseError",
    "PdbExportError",
    "PdbFile",
    "PdbModel",
    "PeIdentity",
    "PeImage",
    "PeSection",
    "Section",
    "TypeInfo",
    "TypeKind",
    "WriteResult",
    "WriteStats",
    "read_pdb",
    "read_pe_identity",
    "read_pe_image",
    "write_pdb",
]
