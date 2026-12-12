"""Arguments passed at each call site of a function, from the decompiler
Shows constants and variable names per call. Keywords: call arguments, parameters at call site, what is passed to.
"""

from ghidra.program.model.pcode import PcodeOp

target = None
callers = []
for symbol in db.imports():
    if symbol.kind != "Function":
        continue
    function = db.function(symbol)
    callers = function.callers[:10]
    if callers:
        target = f"{symbol.library or '?'}::{symbol.name}@{symbol.address}"
        entry = function.raw.getEntryPoint()
        break
calls = []
for caller in callers:
    high = caller.high_function()
    for op in high.getPcodeOps():
        if op.getOpcode() not in (PcodeOp.CALL, PcodeOp.CALLIND):
            continue
        callee = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress())
        resolved = callee.getThunkedFunction(True) if callee is not None and callee.isThunk() else callee
        if resolved is None or resolved.getEntryPoint() != entry:
            continue
        arguments = []
        for index in range(1, op.getNumInputs()):
            node = op.getInput(index)
            if node.isConstant():
                arguments.append(hex(node.getOffset()))
            else:
                variable = node.getHigh()
                arguments.append(str(variable.getName()) if variable is not None and variable.getName() else str(node))
        calls.append({"caller": caller.name, "at": op.getSeqnum().getTarget(), "args": arguments})
{"target": target, "calls": calls}
