"""Use the raw Ghidra API for a write (here: a bookmark) inside db.write
Requires: write
Keywords: bookmark, raw Ghidra write, transaction, NoTransactionException.
"""

address = db.address(db.entry_points[0])


def add_bookmark():
    program.getBookmarkManager().setBookmark(address, "Note", "mecha", "looked at by the AI")


db.write("bookmark the entry point", add_bookmark)
[str(b) for b in program.getBookmarkManager().getBookmarks(address)]
