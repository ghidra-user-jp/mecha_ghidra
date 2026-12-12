"""Who reads or writes a global variable or data address
Keywords: global variable users, data xrefs, read write references.
"""

from mecha_ghidra.api import String


def data_references(target):
    if target is None:
        return {"target": None, "data": None, "users": {}, "hint": "No matching string. Pass a data address or label."}
    users = {}
    for xref in db.xrefs_to(target):
        users.setdefault(xref.function or "(no function)", []).append((db.address(xref.from_address), xref.type))
    data = target if isinstance(target, String) else db.data_at(target)
    return {"target": db.address(target), "data": data, "users": users}


# Pass a String to inspect that member alone. Use 0x40f064 or "my_global" for the whole data item.
data_references(next(iter(db.strings(limit=1)), None))
