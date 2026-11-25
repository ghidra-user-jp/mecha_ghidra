"""Arguments passed at each call site of a function, from the decompiler
Shows constants and variable names per call. Keywords: call arguments, parameters at call site, what is passed to.
"""

from ghidra.program.model.pcode import PcodeOp

target = next(f for f in (db.function(s.name) for s in db.imports()) if f.callers)  # or db.function("CreateFileW")
calls = []
for caller in target.callers[:10]:
    high = caller.high_function()
    for op in high.getPcodeOps():
        if op.getOpcode() not in (PcodeOp.CALL, PcodeOp.CALLIND):
            continue
        callee = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress())
        resolved = callee.getThunkedFunction(True) if callee is not None and callee.isThunk() else callee
        if resolved is None or str(resolved.getName()) != target.name:
            continue
        arguments = []
        for index in range(1, op.getNumInputs()):
            node = op.getInput(index)
            if node.isConstant():
                arguments.append(hex(node.getOffset()))
            else:
                variable = node.getHigh()
                arguments.append(str(variable.getName()) if variable is not None and variable.getName() else str(node))
        calls.append({"caller": caller.name, "at": hex(op.getSeqnum().getTarget().getOffset()), "args": arguments})
{"target": target.name, "calls": calls}
