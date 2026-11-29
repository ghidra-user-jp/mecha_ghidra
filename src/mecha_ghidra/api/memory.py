"""Reading and searching program memory."""

from __future__ import annotations

import re
from typing import Any

from mecha_ghidra.api.refs import address_to_int, to_address
from mecha_ghidra.errors import MechaError

MAX_READ_BYTES = 16 * 1024 * 1024
_PATTERN_TOKEN = re.compile(r"\?\?|\?|[0-9a-fA-F]{2}")


def read_bytes(program: Any, ref: Any, size: int) -> bytes:
    import jpype

    if size < 0 or size > MAX_READ_BYTES:
        raise MechaError("BAD_SIZE", f"size must be between 0 and {MAX_READ_BYTES}, got {size}")
    address = to_address(program, ref)
    buffer = jpype.JArray(jpype.JByte)(size)
    try:
        count = int(program.getMemory().getBytes(address, buffer))
    except Exception as exc:
        raise MechaError(
            "MEMORY_UNREADABLE",
            f"cannot read {size} bytes at {address}: {getattr(exc, 'getMessage', lambda: None)() or exc}",
            hint="The range must lie in an initialized memory block; db.segments lists them.",
        ) from exc
    return memoryview(buffer).tobytes()[:count]


def parse_pattern(pattern: str | bytes) -> tuple[bytes, bytes | None]:
    """``"48 8b ?? 05"`` to ``(bytes, mask)``; ``mask`` is None when nothing is wild."""
    if isinstance(pattern, (bytes, bytearray)):
        if not pattern:
            raise MechaError("BAD_PATTERN", "the byte pattern is empty")
        return bytes(pattern), None
    compact = re.sub(r"[\s,]+|0x", "", pattern)
    tokens = _PATTERN_TOKEN.findall(compact)
    if not tokens or "".join(tokens) != compact:
        raise MechaError(
            "BAD_PATTERN",
            f"cannot parse byte pattern {pattern!r}",
            hint="Use hex byte pairs with ?? for any byte, e.g. '48 8b ?? 05', or pass a bytes object.",
        )
    values = bytes(0 if token.startswith("?") else int(token, 16) for token in tokens)
    mask = bytes(0x00 if token.startswith("?") else 0xFF for token in tokens)
    return values, (None if all(mask) else mask)


def find_bytes(context: Any, values: bytes, mask: bytes | None, limit: int, monitor: Any) -> list[int]:
    program = context.program
    memory = program.getMemory()
    found: list[int] = []
    start = program.getMinAddress()
    while start is not None and len(found) < limit:
        context.check_cancelled()
        hit = memory.findBytes(start, values, mask, True, monitor)
        if hit is None:
            break
        offset = address_to_int(hit)
        if isinstance(offset, int):
            found.append(offset)
        try:
            start = hit.addNoWrap(1)
        except Exception:
            break
    return found


__all__ = ["find_bytes", "parse_pattern", "read_bytes"]
