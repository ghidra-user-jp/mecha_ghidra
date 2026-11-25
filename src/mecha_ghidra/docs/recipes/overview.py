"""Program overview: format, segments, imports by library, largest functions, interesting strings
First call for an unknown binary. Keywords: triage, summary, what is this binary.
"""

imports_by_library = {}
for symbol in db.imports():
    imports_by_library.setdefault(symbol.library or "?", []).append(symbol.name)
largest = sorted(db.functions, key=lambda f: -f.size)[:15]
{
    "info": db.info,
    "segments": db.segments,
    "entry_points": [f.name for f in db.entry_points],
    "imports": {library: names[:40] for library, names in imports_by_library.items()},
    "largest_functions": [(f.name, hex(f.address), f.size) for f in largest],
    "strings_sample": [s.value for s in db.strings(min_length=6, limit=60)],
}
