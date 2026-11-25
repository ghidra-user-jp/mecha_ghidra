"""Entropy of each segment: high values suggest packed or encrypted data
Keywords: packed, encrypted, entropy, compressed section, packer detection.
"""

import math


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts if c)


[
    {
        "segment": s.name,
        "size": s.size,
        "perms": s.perms,
        "entropy": round(entropy(db.bytes(s.start, min(s.size, 1 << 20))), 2),
    }
    for s in db.segments
    if s.initialized and s.size
]
