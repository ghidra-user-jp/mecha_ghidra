"""Search memory for a byte pattern or constant and name the functions that contain the hits
Keywords: find bytes, signature search, magic constant, opcode pattern, wildcard.
"""

pattern = "55 8b ec"  # ?? matches any byte, e.g. "e8 ?? ?? ?? ?? 85 c0"
hits = db.search_bytes(pattern, limit=50)
[(db.address(address), getattr(db.functions.containing(address), "name", None)) for address in hits]
