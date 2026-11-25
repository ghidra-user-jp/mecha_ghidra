"""Short notes for things the javadoc JSON lacks or scatters (enums, id formats, JPype idioms)."""

from __future__ import annotations

NOTES: dict[str, str] = {
    "SourceType": (
        "Where a name or type came from; required by most Ghidra setters.\n"
        "from ghidra.program.model.symbol import SourceType\n"
        "Values: USER_DEFINED (use this for your edits), ANALYSIS, IMPORTED, DEFAULT.\n"
        "Example: db.write('rename', lambda: function.setName('parse_header', SourceType.USER_DEFINED))"
    ),
    "CommentType": (
        "Comment kinds of a code unit.\n"
        "from ghidra.program.model.listing import CommentType\n"
        "Values: EOL, PRE, POST, PLATE, REPEATABLE.\n"
        "db.set_comment(ref, text, kind='pre') and db.comments(ref) cover the common cases."
    ),
    "RefType": (
        "Reference types returned in Xref.type.\n"
        "Calls: UNCONDITIONAL_CALL, COMPUTED_CALL, CONDITIONAL_CALL. Jumps: UNCONDITIONAL_JUMP, CONDITIONAL_JUMP, COMPUTED_JUMP.\n"
        "Data: DATA, READ, WRITE, READ_WRITE, PARAM, INDIRECTION. Xref.is_call is True for the call types.\n"
        "from ghidra.program.model.symbol import RefType"
    ),
    "language id": (
        "Language ids have the form processor:endian:size:variant, compiler ids are short names.\n"
        "Examples: x86:LE:64:default (gcc, windows), x86:LE:32:default, AARCH64:LE:64:v8A, AARCH64:LE:64:AppleSilicon, "
        "ARM:LE:32:v8, ARM:LE:32:Cortex, MIPS:BE:32:default, PowerPC:BE:32:default, RISCV:LE:64:default.\n"
        "open_program(path, language='ARM:LE:32:Cortex', loader='BinaryLoader') loads a raw image; "
        "other loader names: PeLoader, ElfLoader, MachoLoader.\n"
        "db.info.language and db.info.compiler show what an open program uses."
    ),
    "AutoAnalysisManager": (
        "Runs and schedules Ghidra's analyzers.  db.analyze() covers the normal case (headless backend).\n"
        "from ghidra.app.plugin.core.analysis import AutoAnalysisManager\n"
        "manager = AutoAnalysisManager.getAnalysisManager(program)\n"
        "Methods: reAnalyzeAll(AddressSetView), startAnalysis(TaskMonitor), isAnalyzing(), initializeOptions(), "
        "scheduleOneTimeAnalysis(Analyzer, AddressSetView).  Analysis writes: call it inside db.write(...)."
    ),
    "transactions": (
        "Ghidra rejects writes outside a transaction (db.NoTransactionException).\n"
        "db write methods (db.rename, db.set_comment, function.rename, function.set_signature, db.types.apply ...) "
        "each open their own short transaction and are one undo step named 'Mecha: ...'.\n"
        "For raw Ghidra API writes, or to make several edits one step: db.write('description', fn).  fn runs in one "
        "transaction and everything in it is rolled back if it raises.  Do not decompile inside fn.\n"
        "Avoid program.startTransaction(): a transaction that is never ended blocks every later write."
    ),
    "addresses": (
        "db methods take ints, '0x...' strings, names or models, and models carry ints.  Raw Ghidra calls need "
        "Address objects: db.address(ref).\n"
        "Address arithmetic: address.add(16), address.subtract(other) -> int, address.getOffset() -> int, "
        "address.next().  An address set: from ghidra.program.model.address import AddressSet; AddressSet(start, end)."
    ),
    "jpype": (
        "Java interop inside execute (JPype).\n"
        "Java strings arrive as Python str; Java collections iterate; Java arrays index like lists.\n"
        "Byte arrays: bytes(memoryview(java_bytes)) to read; pass Python bytes where a byte[] is expected.\n"
        "New array: import jpype; jpype.JArray(jpype.JByte)(16).  Typed ints: jpype.JInt(5), jpype.JLong(5).\n"
        "Java exceptions are Python exceptions: `except Exception as exc` catches them; exc.getMessage() has the text.\n"
        "A Java interface can be implemented with @jpype.JImplements(Interface) and @jpype.JOverride methods."
    ),
    "monitor": (
        "`monitor` is the TaskMonitor of the current execute call: pass it to any Ghidra method that takes one so "
        "the call stops at timeout or cancel.  monitor.isCancelled() tells; monitor.checkCancelled() raises.\n"
        "Do not create ConsoleTaskMonitor (it writes to stdout)."
    ),
    "pcode": (
        "Decompiler-level pcode of a function: high = db.function(ref).high_function()\n"
        "for op in high.getPcodeOps(): op.getOpcode(), op.getMnemonic(), op.getInputs(), op.getOutput(), "
        "op.getSeqnum().getTarget() (address).\n"
        "from ghidra.program.model.pcode import PcodeOp; PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.COPY, PcodeOp.LOAD ...\n"
        "A varnode: isConstant(), getOffset(), getAddress(), getHigh() (HighVariable: getName(), getDataType()), "
        "getDef() (the op that defined it).  Raw (instruction-level) pcode: instruction.raw.getPcode()."
    ),
    "namespaces and classes": (
        "Function.namespace is the parent namespace or class ('Foo::Bar').  Names with '::' resolve: "
        "db.function('Foo::method').\n"
        "All classes: [s for s in db.symbols() if s.kind == 'Class'].  Raw: program.getSymbolTable().getClassNamespaces()."
    ),
}

__all__ = ["NOTES"]
