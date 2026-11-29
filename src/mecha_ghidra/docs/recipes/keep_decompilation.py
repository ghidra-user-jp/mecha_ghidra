"""Decompile many functions once, keep the code in a variable, and search it in later calls
Keywords: grep decompiled code, search pseudocode, cache decompilation, find pattern in all functions.
"""

import re

code = db.decompile([f for f in db.functions if not f.is_thunk][:150])  # stays in `code` for later calls
pattern = re.compile(r"CreateWindow|malloc|memcpy")
{name: sorted(set(pattern.findall(text))) for name, text in code.items() if pattern.search(text)}
