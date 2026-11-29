"""Server settings: one frozen value built by the CLI and read everywhere else."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PROJECT_NAME = "mecha"
DEFAULT_HTTP_PORT = 8081
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TIMEOUT_SECONDS = 3600.0
DEFAULT_REPLY_DEADLINE_SECONDS = 45.0
DEFAULT_MAX_OUTPUT_CHARS = 24_000
MAX_OUTPUT_CHARS_LIMIT = 400_000
STREAM_CAPTURE_CHARS = 4_000


@dataclass(frozen=True)
class SharedProjectSettings:
    """Ghidra Server credentials installed in the JVM at start-up (headless only)."""

    user: str
    # Read from the environment and removed from it before the JVM starts.
    password: str = field(repr=False)


@dataclass(frozen=True)
class BsimSettings:
    """Default BSim database; the password never reaches model-written code through the API."""

    url: str
    password: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Settings:
    ghidra_path: Path | None = None
    backend: str = "headless"  # "headless" | "gui"
    project_location: Path | None = None
    project_name: str = DEFAULT_PROJECT_NAME
    open_paths: tuple[str, ...] = ()
    import_roots: tuple[Path, ...] = ()
    read_only: bool = False
    autosave: bool = True
    transport: str = "stdio"  # "stdio" | "http"
    host: str = "127.0.0.1"
    port: int = DEFAULT_HTTP_PORT
    http_path: str = "/mcp"
    auth_token: str | None = field(default=None, repr=False)
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_timeout: float = MAX_TIMEOUT_SECONDS
    reply_deadline: float = DEFAULT_REPLY_DEADLINE_SECONDS
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS
    shared: SharedProjectSettings | None = None
    bsim: BsimSettings | None = None
    log_level: str = "INFO"

    @property
    def gui(self) -> bool:
        return self.backend == "gui"

    def features(self) -> dict[str, bool]:
        """What the API digest and the search index may mention."""
        return {
            "gui": self.gui,
            "shared": self.shared is not None,
            "bsim": self.bsim is not None,
            "write": not self.read_only,
        }


__all__ = [
    "DEFAULT_HTTP_PORT",
    "DEFAULT_MAX_OUTPUT_CHARS",
    "DEFAULT_PROJECT_NAME",
    "DEFAULT_REPLY_DEADLINE_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_OUTPUT_CHARS_LIMIT",
    "MAX_TIMEOUT_SECONDS",
    "STREAM_CAPTURE_CHARS",
    "BsimSettings",
    "Settings",
    "SharedProjectSettings",
]
