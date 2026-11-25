"""Decompile several functions in one call
Pass names, addresses or Function models; the result maps each name to its C code. Keywords: batch decompile, multiple functions.
"""

targets = sorted(db.functions, key=lambda f: -f.size)[:3]  # or: ["main", 0x401000, "FUN_00401040"]
db.decompile(targets)
