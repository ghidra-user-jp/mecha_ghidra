"""Check a program out of the Ghidra Server project, change it, and check it in
Requires: shared, write
Keywords: version control, checkout, checkin, commit, Ghidra Server, shared project, add to version control.
A versioned file that is not checked out is a read-only view: check out first, then edit.
Headless Ghidra cannot merge, so the exclusive checkout is the safe one.
"""

status = db.shared.status()
if not status["versioned"]:
    db.save()
    status = db.shared.add("first version")  # shares a private file; it is not checked out afterwards
if not status["checked_out"]:
    status = db.shared.checkout(exclusive=True)
db.set_comment(db.info.min_address, "reviewed", kind="plate")  # ... the edits ...
db.save()
db.shared.checkin("describe the change")  # the new status: version went up, still checked out
