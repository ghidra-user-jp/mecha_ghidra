"""Read a table of integers or pointers from memory and resolve the pointers
Keywords: pointer table, vtable, jump table, array of pointers, read dwords.
"""

start = db.address(db.info.image_base)  # address of the table
count, size = 8, int(program.getDefaultPointerSize())  # entries and entry size in bytes
space = program.getAddressFactory().getDefaultAddressSpace()
address_bits = int(space.getSize())
unit = int(space.getAddressableUnitSize())  # pointers count addressable units, db takes byte offsets
rows = []
for index in range(count):
    value = db.read_int(start.add(index * size), size)
    target = db.functions.containing(value * unit) if value < 1 << address_bits else None
    rows.append({"index": index, "value": hex(value), "function": getattr(target, "name", None)})
rows
