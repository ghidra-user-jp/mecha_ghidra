"""Project file listing and lookup shared by the GUI and headless backends."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from itertools import islice
from pathlib import Path
from typing import Any

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import LocatedProgram
from mecha_ghidra.runtime.paths import project_files_in

MAX_PROJECT_FILES = 500
MAX_IMPORT_MATCHES = 10
PROGRAM_CONTENT_TYPE = "Program"


def shared_state(domain_file: Any, *, view_version: int | None = None) -> dict[str, Any] | None:
    """Version-control facts of a project file, or None when it is not under version control."""
    if domain_file is None or not domain_file.isVersioned():
        return None
    checked_out = bool(domain_file.isCheckedOut())
    state: dict[str, Any] = {
        "versioned": True,
        "checked_out": checked_out,
        "version": int(domain_file.getVersion()) if checked_out or view_version is None else view_version,
        "latest_version": int(domain_file.getLatestVersion()),
    }
    if state["checked_out"]:
        state["exclusive"] = bool(domain_file.isCheckedOutExclusive())
        state["modified_since_checkout"] = bool(domain_file.modifiedSinceCheckout())
    return state


def list_project_files(data: Any, *, tabs: set[str] | None = None) -> list[dict[str, Any]]:
    """Limit the displayed list only. A lookup must search beyond this page."""
    files = []
    for item in islice(project_files_in(data.getRootFolder()), MAX_PROJECT_FILES):
        path = str(item.getPathname())
        entry: dict[str, Any] = {"path": path, "type": str(item.getContentType())}
        if tabs is not None and path in tabs:
            entry["open_in_ghidra"] = True
        shared = shared_state(item)
        if shared is not None:
            entry["shared"] = shared
        files.append(entry)
    return files


class ProjectLookup:
    """Resolve one open request without importing or opening a program."""

    def __init__(self, data: Any, path: str, check_cancelled: Callable[[], None] | None = None):
        self.data = data
        self.path = path
        self.local = Path(path).expanduser()
        self.check_cancelled = check_cancelled

    def _files(self) -> Iterator[Any]:
        return project_files_in(self.data.getRootFolder(), check_cancelled=self.check_cancelled)

    def by_path(self) -> Any | None:
        name = self.path.replace("\\", "/")
        if self.path.startswith("/") or ("/" in name and not self.local.exists()):
            return self.data.getFile("/" + name.lstrip("/"))
        return None

    def by_name(self) -> list[Any]:
        # Never turn a missing path into a match for just its last component.
        if "/" in self.path or "\\" in self.path:
            return []
        return [item for item in self._files() if str(item.getName()) == self.path]

    def by_digest(
        self,
        digest: str,
        *,
        refine: Callable[[LocatedProgram, Any], LocatedProgram | None] | None = None,
    ) -> LocatedProgram | None:
        """Count matches only after applying any headless import options."""
        matches = []
        for item in self._files():
            if str(item.getContentType()) != PROGRAM_CONTENT_TYPE:
                continue
            target = LocatedProgram.capture(item)
            metadata = item.getMetadata()
            candidate = target.match_source(metadata, digest)
            if candidate is not None and refine is not None:
                candidate = refine(candidate, metadata)
            if candidate is not None:
                matches.append(candidate)
                if len(matches) == MAX_IMPORT_MATCHES:
                    break
        if len(matches) > 1:
            raise MechaError(
                "AMBIGUOUS_IMPORT",
                "Multiple project programs match the file and import options."
                if refine is not None
                else "Multiple project programs match the file.",
                hint="Use open_program with the exact project path of the copy you want.",
                details={"candidates": sorted(match.key for match in matches)},
            )
        return matches[0] if matches else None
