"""Where ``open_program`` may import files from.

This is a guard rail for the tool, not a sandbox: code run through ``execute``
can read any file the server process can.  The security boundary is the
process or container.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mecha_ghidra.errors import PATH_NOT_ALLOWED, PROGRAM_NOT_FOUND, MechaError

_HASH_CACHE: dict[tuple[str, int, int], str] = {}


def project_files_in(folder: Any) -> Iterator[Any]:
    """Walk project files lazily so only presentation needs a size limit."""
    yield from folder.getFiles()
    for child in folder.getFolders():
        yield from project_files_in(child)


def resolve_import_path(path: str, roots: tuple[Path, ...]) -> Path:
    """The real path of a file to import, checked against the allowed roots."""
    candidate = Path(path).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise MechaError(
            PROGRAM_NOT_FOUND,
            f"{path!r} is neither a program in the project nor a readable file",
            hint="list_programs shows the project's files. For a new binary pass a path the server can read"
            + (f" (allowed roots: {', '.join(str(root) for root in roots)})." if roots else "."),
        ) from exc
    if not resolved.is_file():
        raise MechaError(PROGRAM_NOT_FOUND, f"{resolved} is not a file")
    if roots:
        allowed = [root.expanduser().resolve() for root in roots]
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise MechaError(
                PATH_NOT_ALLOWED,
                f"{resolved} is outside the directories this server may import from",
                hint="Allowed roots: " + ", ".join(str(root) for root in allowed) + ".",
            )
    return resolved


def file_sha256(path: Path) -> str:
    """SHA-256 of a file, cached by path, size and modification time."""
    stat = path.stat()
    key = (str(path), stat.st_size, stat.st_mtime_ns)
    cached = _HASH_CACHE.get(key)
    if cached is None:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        cached = _HASH_CACHE[key] = digest.hexdigest()
    return cached


__all__ = ["file_sha256", "resolve_import_path"]
