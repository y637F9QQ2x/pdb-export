# PDB Export

PDB Export writes the function and data names, prototypes and types that
Binary Ninja recovered into a PDB file matched to the analysed PE image.
WinDbg, cdb and other debuggers that read PDB files then show these names in
stack traces and in the `x`, `ln`, `dt`, `dx` and `dv` commands, and they
accept breakpoints by name.

A Windows debugger loads a PDB for a module only when the GUID and age in the
PDB equal the ones in the module's CodeView (`RSDS`) debug record.  PDB Export
reads that record from the PE image on disk and writes the same GUID and age
into the PDB, so the debugger accepts the file without being told to ignore a
mismatch.

## PDB contents

The file is a standard PDB (an MSF 7.0 container), written by a pure-Python
writer.  It holds:

* Public symbols for every function and named data variable, at their
  section and offset, as the linker would list them.  C++ functions keep
  their decorated (mangled) name here.
* Function records with their length and prototype, and a record for each
  parameter with its name and type.  The parameter records carry no
  location: debuggers list the parameters but show their values as
  unavailable.
* Global variable records with their types.
* Type records for structures, classes (with base classes), unions,
  enumerations, bit-fields, arrays, pointers, `const` and `volatile`, and
  function types with their calling convention.  Every named type that the
  PDB describes also gets a typedef name (`S_UDT`), which `dt module!Name`
  uses to find it.  A name that Binary Ninja keeps for `void` (as it does for
  some types it cannot describe) becomes a typedef of `void`.  A field list
  too long for one record continues in further records, the way Microsoft's
  tools write it.  Usage explains which of the view's named types the PDB
  describes.
* A copy of the image's section headers, the section map, the section
  contributions, and the global and public symbol hash tables that a
  debugger uses to look up names and addresses.

## Installation

Install it through the Extension Manager (`Plugins > Manage Extensions`), or
clone this repository into your Binary Ninja user plugins folder.  It needs
no Python packages beyond the standard library.

## Usage

Open a PE image that has a CodeView (`RSDS`) debug record and run
`Plugins > PDB Export > Export PDB...`.

The command asks where to save the PDB and suggests the file name that the
image's CodeView record names.  It then collects the view's functions, data
variables and types and writes the PDB in a background task, which you can
cancel from Binary Ninja's task list.  The PDB is first written to a
temporary file next to the target and then renamed into place, and an
existing PDB is replaced only by a complete one.  A report shows what was
written and what could not be described.

With the `types` scope (the default), the PDB describes the view's user types
and every type that the exported functions and variables, or those user
types, refer to, directly or through other types.  User types are Binary
Ninja's User Types: the types that you or a plugin created or edited.  Every
prototype, variable and user type can then be shown whole.  The other types
that Binary Ninja added to the analysis are left out.  These System Types
are platform types, types imported from type libraries or debug info, and
types the analysis created, and even a small image often has thousands of
them.  The report counts the user types, the other types described because
something refers to them, and the other types left out.  Turn on
`pdb_export.allTypes` to describe every named type of the view.

To use the PDB, keep the file name that the image expects and add its folder
to the debugger's symbol path, for example in WinDbg or cdb:

```
.sympath+ C:\path\to\folder
.reload /f module.exe
```

The command needs a PE image with a CodeView record.  For any other view it
explains why a PDB cannot be matched and writes nothing.

## Settings

| Setting | Title | Default | Effect |
| --- | --- | --- | --- |
| `pdb_export.scope` | Export Scope | `types` | `publics`: public symbols only. `prototypes`: also function records with prototypes and parameters, and global variable records with their types (structures, unions and enumerations are named but not described). `types`: also the members of the structures, unions and enumerations and a typedef name for each named type: the view's user types and every type the exported functions, variables and user types refer to (every named type of the view with `pdb_export.allTypes`). |
| `pdb_export.includeData` | Export Data Variables | on | Also export named data variables (public symbols, and global variable records with their types), not only functions. |
| `pdb_export.allTypes` | Export All Types | off | With the `types` scope, describe every named type of the view, including the System Types Binary Ninja added from the platform, type libraries, debug info and analysis. Off: the view's user types and the types the exported symbols and user types refer to. |

## Limitations

* Only PE images with a CodeView `RSDS` record can be matched.  Older `NB10`
  records, which carry a time stamp instead of a GUID, are not supported.
* The PDB holds no line numbers, source files, local variables, parameter
  locations or frame data.  A debugger cannot step through source with it,
  and it shows parameter values as unavailable.  Debuggers unwind x64 and
  ARM64 stacks from the image's own unwind data; on x86 they fall back to
  their frame heuristics.
* C++ methods, virtual function tables, templates and member access levels
  are not described, and every member is public.  Function records use
  Binary Ninja's short (qualified) name; public symbols use the decorated
  one.
* On x86, Binary Ninja often names a C function by its decorated linker
  symbol (`_f`, `_f@8` or `@f@8`), for example when the names come from the
  image's PDB or its exports.  The PDB keeps that name exactly as Binary
  Ninja gives it.  A `__cdecl` function then shows as `_f` with its
  prototype, where the compiler's own PDB shows `f`.  cdb undecorates the
  public symbol of a `__stdcall` or `__fastcall` function (`_f@8`, `@f@8`)
  and shows `f` without its prototype.  It does not find such a function by
  its decorated name, and it does not with the compiler's own PDB either.
* Functions and variables outside every section of the image (such as the
  PE headers that Binary Ninja names) cannot be given a section and offset.
  They are left out, and the report counts them.
* Names longer than 4000 bytes are shortened.  Two names that differ only
  after that point may then show and look up in a debugger as one name.  A
  shortened structure, union or enumeration name ends in a digest of the
  whole name, which keeps those types apart.  Symbol names longer than 2000
  characters are written whole up to the 4000-byte limit, but debuggers built
  on dbghelp may show them shortened; the report counts them.
* Types nested more than 64 levels deep are cut, and the report counts them.
  Named structures, classes, unions and enumerations never count as nesting,
  because the PDB refers to them by name wherever they appear: held by value,
  as a base class, in an array, through a pointer, or as a function's
  parameter or return type.
* A type that Binary Ninja knows only by a name it does not define (a
  missing or self-referencing typedef), or a type of an unsupported size, is
  written as raw bytes of its size (`unsigned char[N]`).  Members, parameters
  and variables of that type keep their place.  The report counts these
  types, and anything without a known size that had to be left out.
* The PDB was tested with the Windows SDK debuggers (cdb and dbghelp,
  version 10.0.28000) on x64 and x86 images built with MSVC: matching, `x`,
  `ln`, `dt`, `dx`, `dv`, breakpoints by name and stack traces.  Visual
  Studio, WinDbg's graphical interface, Time Travel Debugging and ARM images
  were not tested.
* The export was run inside Binary Ninja 6.0 on live views of x64 and x86
  images built with MSVC and of a Windows system DLL.  The command and its
  settings register, the functions, variables, types and image identity it
  collects match Binary Ninja's analysis, and cdb loaded every PDB it wrote
  as the image's matching symbols.  Not tested: the interactive
  `Export PDB...` command path itself (its save dialog, progress and report),
  views opened from a `.bndb` database or rebased to another image base,
  ARM64 images, and debuggers other than cdb and dbghelp.

## Prior art

Writing a disassembler's names and types into a PDB was worked out and shared
by others before this helper, and their work is gratefully acknowledged:

* [binja_pdbgen](https://github.com/trumank/binja_pdbgen) by trumank (MIT) is
  a native Binary Ninja plugin written in Rust that writes a PDB matched to
  the PE image with the functions Binary Ninja found as public symbols.
* [FakePDB](https://github.com/Mixaill/FakePDB) by Mixaill (Apache-2.0) is an
  IDA Pro plugin and command-line tool that writes a PDB with the names IDA
  Pro found, using LLVM's PDB writer.
* [DWARF Export](https://github.com/Vector35/binaryninja-api/tree/dev/plugins/dwarf/dwarf_export)
  by Vector 35 ships with Binary Ninja (its *Export as DWARF* command) and
  writes Binary Ninja's types, functions and data variables as DWARF in an
  ELF file.  Its source is part of
  [binaryninja-api](https://github.com/Vector35/binaryninja-api) (MIT); the
  plugin's own crate declares Apache-2.0.
* The [LLVM project](https://llvm.org/docs/PDB/index.html) (Apache-2.0 with
  LLVM exceptions) documents the PDB and CodeView formats; its `lld-link`
  linker writes PDB files and `llvm-pdbutil` dumps them.  Microsoft published
  the reference implementation's sources as
  [microsoft-pdb](https://github.com/microsoft/microsoft-pdb) (MIT).

No code from these projects is used; this implementation follows the public
PE/COFF documentation and the public documentation of the PDB and CodeView
formats (the LLVM project's PDB format documentation and Microsoft's
microsoft-pdb repository).  PDB Export is not affiliated with or endorsed by
Vector 35, Microsoft or the authors of the projects above.

## Development

```
python -m pytest
```

The suite runs against a fake `binaryninja` package in
`tests/fake_binaryninja`.  The tests read back every PDB they write with the
plugin's own bounds-checked PDB reader (`pdb_export/core/reader.py`), which
also checks the hash tables a debugger relies on, and the reader is fuzzed
with seeded mutations.  The reader gives each file one work budget,
proportional to the file's size and capped by an absolute ceiling.  That
budget pays for the parsing and for every question asked of the file, and a
crafted file cannot make the reader hang or use time and memory out of
proportion to its size.  Property tests check this on files built to
multiply the work.  The tests generate the PE images and PDBs they use.

Opt-in environment variables:

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | Binary Ninja installation for `tests/test_api_conformance.py` (skipped when none is found) |
| `PDB_EXPORT_REAL` | Folder of `.pdb` files that `tests/test_real_pdbs.py` parses with the built-in reader (skipped when unset) |

CI runs the suite on CPython 3.10, 3.11, 3.12 and 3.13 (Linux and Windows).

## License

`.github/workflows/release.yml` is the release workflow from Vector 35's
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license),
reproduced as published, with thanks.  Everything else in this repository:
MIT, see [LICENSE](LICENSE).
