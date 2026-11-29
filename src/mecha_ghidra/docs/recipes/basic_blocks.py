"""Basic blocks of a function and where each one goes
Keywords: control flow graph, CFG, basic blocks, branches.
"""

from ghidra.program.model.block import BasicBlockModel

function = db.entry_points[0]  # or db.function("name")
model = BasicBlockModel(program)
blocks = []
iterator = model.getCodeBlocksContaining(function.raw.getBody(), monitor)
while iterator.hasNext():
    block = iterator.next()
    targets = []
    destinations = block.getDestinations(monitor)
    while destinations.hasNext():
        reference = destinations.next()
        targets.append((str(reference.getFlowType()), str(reference.getDestinationAddress())))
    blocks.append({"start": str(block.getMinAddress()), "end": str(block.getMaxAddress()), "to": targets})
{"function": function.name, "blocks": blocks}
