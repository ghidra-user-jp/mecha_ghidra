"""Imports grouped by library, with how many places use each
Keywords: import table, imported functions, DLL imports, API list.
"""

grouped = {}
for symbol in db.imports():
    grouped.setdefault(symbol.library or "?", {})[symbol.name] = len(db.xrefs_to(symbol.name))
grouped
