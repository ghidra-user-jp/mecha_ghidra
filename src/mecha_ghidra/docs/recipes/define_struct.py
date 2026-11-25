"""Define a struct from C, apply it to data, and retype a function's variable
Requires: write
Keywords: create structure, apply data type, set variable type, C declaration.
"""

db.types.parse_c("struct recipe_point { int x; int y; };")
function = next(f for f in db.functions if f.variables())
variable = function.variables()[0]
function.set_variable_type(variable.name, "recipe_point *")
{"type": db.types.get("recipe_point"), "variable": [v for v in function.variables() if v.name == variable.name]}
