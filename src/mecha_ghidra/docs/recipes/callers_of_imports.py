"""Who calls these imported APIs: call sites grouped by API
One call instead of one xref query per API. Keywords: callers of import, API usage, who calls CreateFile, xrefs to imported function.
"""

wanted = [s.name for s in db.imports()][:8]  # or: ["CreateFileW", "WriteFile", "connect"]
usage = {}
for name in wanted:
    sites = db.xrefs_to(name)
    usage[name] = sorted({(x.function or "?", hex(x.from_address)) for x in sites if isinstance(x.from_address, int)})
usage
