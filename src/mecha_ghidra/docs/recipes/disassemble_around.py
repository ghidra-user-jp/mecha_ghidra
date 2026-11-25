"""Disassemble around an address, with the function it belongs to
Keywords: instructions at address, assembly listing, disasm.
"""

address = db.entry_points[0].address  # or any address
function = db.functions.containing(address)
{"function": function, "instructions": db.disassemble(address, 24)}
