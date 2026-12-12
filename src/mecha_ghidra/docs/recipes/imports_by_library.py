"""Imports grouped by library, with how many places use each
Keywords: import table, imported functions, DLL imports, API list.
"""

grouped = {}
for symbol in db.imports():
    key = f"{symbol.name}@{symbol.address}"
    grouped.setdefault(symbol.library or "?", {})[key] = len(db.xrefs_to(symbol))
grouped
