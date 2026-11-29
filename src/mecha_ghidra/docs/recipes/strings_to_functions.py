"""Find the functions that use strings matching a pattern
Keywords: string references, which function uses this string, error message, URL, format string.
"""

pattern = r"error|fail|invalid|http|%s"  # case-insensitive regex
table = []
for string in db.strings(pattern, xrefs=True, limit=200):
    users = sorted({x.function for x in string.xrefs if x.function})
    table.append({"address": hex(string.address), "value": string.value[:120], "used_by": users})
table
