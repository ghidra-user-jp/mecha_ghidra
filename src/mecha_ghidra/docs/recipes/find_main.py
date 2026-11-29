"""Find main / WinMain starting from the entry point
Walks the call graph from the entry and shows the non-library candidates. Keywords: locate main, program start, entry point.
"""

entry = db.entry_points[0]
graph = db.callgraph(entry, depth=3)
candidates = []
for name, callees in graph.items():
    for callee in callees:
        if callee.startswith("FUN_") or "main" in callee.lower():
            candidates.append((name, callee))
{"entry": entry, "callgraph": graph, "candidates": sorted(set(candidates))}
