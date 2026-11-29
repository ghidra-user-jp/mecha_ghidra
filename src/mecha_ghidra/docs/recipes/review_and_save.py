"""Review what changed, undo the last step, and save
Requires: write
Keywords: undo, save program, revert change, persist.
"""

function = next(iter(db.functions))
function.set_comment("temporary note")
undone = db.undo()  # ['comment on ...']: only steps made through db
db.save()  # writes the program to the project
{"undone": undone, "unsaved": bool(program.isChanged())}
