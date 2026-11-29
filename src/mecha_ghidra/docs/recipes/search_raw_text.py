"""Find text in raw memory where Ghidra defined no string (Go, Rust, packed data), then who refers to it
Keywords: missing strings, Go strings, Rust strings, string not found, raw memory text search.
"""

text = "Hello"  # the text you are looking for
found = []
for address in db.search_text(text, limit=20):
    refs = db.xrefs_to(address)
    found.append(
        {
            "address": hex(address),
            "context": db.bytes(address, 48).split(b"\x00")[0][:48].decode("utf-8", "replace"),
            "used_by": sorted({x.function for x in refs if x.function}),
        }
    )
found
