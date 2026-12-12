"""Find text in raw memory where Ghidra defined no string (Go, Rust, packed data), then who refers to it
Keywords: missing strings, Go strings, Rust strings, string not found, raw memory text search.
"""

text = "Hello"  # the text you are looking for
utf16 = "utf-16-be" if program.getLanguage().isBigEndian() else "utf-16-le"
wide = text.encode(utf16)
found = []
for address in db.search_text(text, limit=20):
    refs = db.xrefs_to(address)
    data = db.bytes(address, max(48, len(wide)))
    encoding = utf16 if data.startswith(wide) else "utf-8"
    found.append(
        {
            "address": db.address(address),
            "context": data[:48].decode(encoding, "replace").split("\x00", 1)[0],
            "used_by": sorted({x.function for x in refs if x.function}),
        }
    )
found
