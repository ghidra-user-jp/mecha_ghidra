"""Find functions similar to one of this program's in the BSim database
Requires: bsim
Keywords: BSim, similar functions, function similarity, code reuse, library identification.
db.bsim.query() without refs asks for every function of the program (at most 2000 per call).
"""

function = sorted(db.functions, key=lambda f: -f.size)[0]
found = db.bsim.query(function, similarity=0.7, max_matches=10)
# [{function, address, matches: [{executable, function, address, similarity, confidence, architecture, ...}]}]
[(m["executable"], m["function"], m["similarity"]) for m in found[0]["matches"] if not m.get("same_program")] or found
