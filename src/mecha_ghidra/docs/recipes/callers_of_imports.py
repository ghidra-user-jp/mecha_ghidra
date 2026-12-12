"""Who calls these imported APIs: call sites grouped by API
One call instead of one xref query per API. Keywords: callers of import, API usage, who calls CreateFile, xrefs to imported function.
"""

wanted = db.imports()[:8]  # or db.imports("CreateFileW|WriteFile|connect")
usage = {}
for symbol in wanted:
    sites = db.xrefs_to(symbol)
    key = f"{symbol.library or '?'}::{symbol.name}@{symbol.address}"
    usage[key] = sorted({(x.function or "?", x.to_wire()["from_address"]) for x in sites})
usage
