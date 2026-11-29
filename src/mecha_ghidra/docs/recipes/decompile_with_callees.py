"""Decompile a function together with the functions it calls
Keywords: decompile call tree, function and callees, context for a function.
"""

root = db.entry_points[0]  # or db.function("name")
targets = [root] + [c for c in root.callees if not c.is_external and not c.is_thunk][:10]
db.decompile(targets)
