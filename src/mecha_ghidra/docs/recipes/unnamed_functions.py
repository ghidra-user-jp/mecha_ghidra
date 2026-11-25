"""List unnamed functions (FUN_*), largest first, with caller counts
Keywords: unanalysed functions, rename candidates, FUN_ functions, stripped binary.
"""

unnamed = [f for f in db.functions if f.name.startswith("FUN_") and not f.is_thunk]
unnamed.sort(key=lambda f: -f.size)
[{"name": f.name, "size": f.size, "callers": len(f.callers), "callees": len(f.callees)} for f in unnamed[:60]]
