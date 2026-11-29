"""Rename several functions and comment them as one undoable step
Requires: write
Keywords: bulk rename, batch rename, annotate functions, prefix.
"""

plan = {f.name: ("renamed_" + f.name, "renamed by recipe") for f in list(db.functions)[:2]}  # {old: (new, comment)}


def apply():
    for old, (new, comment) in plan.items():
        function = db.function(old)
        function.rename(new)
        function.set_comment(comment)


db.write(f"rename {len(plan)} functions", apply)
[db.function(new).name for new, _ in plan.values()]
