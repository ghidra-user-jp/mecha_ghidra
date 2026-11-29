"""Compare two open programs: function names only in one of them, and size changes
Keywords: diff binaries, compare versions, patch diff, two programs.
"""

names = list(programs)  # open programs; open the second with open_program first
other = programs[names[-1]]  # compares db with the last opened one (itself when only one is open)
mine = {f.name: f.size for f in db.functions}
theirs = {f.name: f.size for f in other.functions}
{
    "only_here": sorted(set(mine) - set(theirs))[:100],
    "only_there": sorted(set(theirs) - set(mine))[:100],
    "size_changed": sorted((n, mine[n], theirs[n]) for n in mine.keys() & theirs.keys() if mine[n] != theirs[n])[:100],
}
