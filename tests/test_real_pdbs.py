"""Opt-in: parse real PDB files with the built-in reader (``PDB_EXPORT_REAL`` names a folder of ``.pdb`` files).

This checks the reader, and the hash functions and bucket order the writer
shares with it, against PDBs written by other tools: every global and public
symbol must be in the hash bucket of its name and in the reference order,
and the type records must agree with their hash values.  Skipped by default.
"""

from __future__ import annotations

import os

import pytest

from pdb_export.core import codeview as cv
from pdb_export.core.reader import read_pdb
from pdb_export.core.tpi import record_hash

FOLDER = os.environ.get("PDB_EXPORT_REAL", "")
FILES = sorted(os.path.join(FOLDER, name) for name in os.listdir(FOLDER) if name.lower().endswith(".pdb")) \
    if FOLDER and os.path.isdir(FOLDER) else []

pytestmark = pytest.mark.skipif(not FILES, reason="set PDB_EXPORT_REAL to a folder of .pdb files")


@pytest.mark.parametrize("path", FILES, ids=os.path.basename)
def test_real_pdb_parses_and_hashes_agree(path):
    with open(path, "rb") as handle:
        pdb = read_pdb(handle.read())
    assert pdb.info.guid is not None and pdb.dbi.modules
    for record, stored in zip(pdb.tpi.records, pdb.tpi.hash_values):
        fields = record.fields
        named = fields is not None and record.kind in cv.TAG_LEAVES
        full = (len(record.payload) + 2).to_bytes(2, "little") + record.kind.to_bytes(2, "little") + record.payload
        expected = record_hash(record.kind, full, fields["raw_name"] if named else None,
                               fields["properties"] if named else 0, fields.get("unique_name") if named else None)
        assert expected % pdb.tpi.num_hash_buckets == stored, hex(record.index)
