"""Who reads or writes a global variable or data address
Keywords: global variable users, data xrefs, read write references.
"""

target = db.strings(limit=1)[0].address  # or: 0x40f064, or a label name
users = {}
for xref in db.xrefs_to(target):
    users.setdefault(xref.function or "(no function)", []).append((hex(xref.from_address), xref.type))
{"target": hex(target), "data": db.data_at(target), "users": users}
