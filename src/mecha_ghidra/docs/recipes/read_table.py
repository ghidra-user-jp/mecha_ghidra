"""Read a table of integers or pointers from memory and resolve the pointers
Keywords: pointer table, vtable, jump table, array of pointers, read dwords.
"""

start = db.info.image_base  # address of the table
count, size = 8, 4  # entries and entry size (4 or 8 bytes)
rows = []
for index in range(count):
    value = db.read_int(start + index * size, size)
    target = db.functions.containing(value) if db.info.min_address <= value <= db.info.max_address else None
    rows.append({"index": index, "value": hex(value), "function": getattr(target, "name", None)})
rows
