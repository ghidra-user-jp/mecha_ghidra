"""Everything about one function: signature, callers, callees, strings, comments, code
Keywords: analyse function, function summary, understand function.
"""

f = db.entry_points[0] if db.entry_points else next(iter(db.functions))  # or: db.function("name or address")
{
    "function": f,
    "callers": [c.name for c in f.callers],
    "callees": [c.name for c in f.callees],
    "strings": [s.value for s in f.strings()],
    "comments": db.comments(f),
    "code": f.decompile(),
}
