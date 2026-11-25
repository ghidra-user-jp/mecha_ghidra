"""Work on what the user is looking at in Ghidra
Requires: gui
Keywords: current address, current function, cursor, selection, what the user sees, navigate.
The cursor may be in another program than `db`: context["is_session_program"] tells.
"""

context = db.gui.context()
here = context["address"] if context["is_session_program"] else None
function = db.functions.containing(here) if here else None
{"context": context, "function": function, "code": function.decompile() if function else None}
