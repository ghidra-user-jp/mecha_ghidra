"""Look for well-known cryptographic constants and name the functions near them
Keywords: crypto detection, AES S-box, SHA-256, MD5, CRC32, find encryption.
"""

signatures = {
    "AES S-box": "63 7c 77 7b f2 6b 6f c5",
    "AES inverse S-box": "52 09 6a d5 30 36 a5 38",
    "SHA-256 K (LE)": "98 2f 8a 42 91 44 37 71",
    "SHA-256 init (LE)": "67 e6 09 6a 85 ae 67 bb",
    "MD5 / SHA-1 init (LE)": "01 23 45 67 89 ab cd ef",
    "CRC32 table (LE)": "96 30 07 77 2c 61 0e ee",
    "ChaCha/Salsa sigma": "65 78 70 61 6e 64 20 33",
}
found = {}
for name, pattern in signatures.items():
    hits = db.search_bytes(pattern, limit=5)
    if hits:
        found[name] = [(db.address(a), sorted({x.function for x in db.xrefs_to(a) if x.function})) for a in hits]
found or "no known constants found"
