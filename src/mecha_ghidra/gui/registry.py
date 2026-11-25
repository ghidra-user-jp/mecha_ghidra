"""Where the Ghidra GUI runtimes of this OS user announce themselves, so relays find them.

One directory per OS user, which only its owner can read, holds three files
per project; ``<key>`` comes from the ``.gpr`` file's ``st_dev`` and
``st_ino``, so every name of the same file (a symlink, a hardlink, another
case on a case-insensitive disk) is the same project:

- ``<key>.lock``: the runtime holds an OS file lock on it while it lives.  A
  relay that can take the lock knows no runtime is alive; no PID is involved,
  so a reused PID never fools it.  The OS drops the lock when the process
  ends, however it ends.
- ``<key>.json``: the runtime's record (endpoint, bearer token, version,
  state), readable by the owner only.
- ``<key>.launch.lock``: a relay holds it while it looks for the runtime and
  starts one, so concurrent first starts make one runtime.

Ghidra's own project lock stays the last protection against two runtimes.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, TypeVar

from mecha_ghidra import __version__

REGISTRY_FORMAT = 2

STARTING = "starting"
READY = "ready"
FAILED = "failed"

# How long a relay waits for another relay's launch, and for the runtime it starts to register.
LAUNCH_WAIT_SECONDS = 60.0
# Windows refuses to replace or delete a file while another process has it open (a relay reading
# the record), and to open one that a replace is taking away: PermissionError, for as long as the
# other handle stays open.
_SHARING_RETRY_SECONDS = 2.0
_SHARING_RETRY_INTERVAL = 0.01

T = TypeVar("T")


def _retry_sharing(operation: Callable[[], T], *, windows: bool = os.name == "nt") -> T:
    """``operation()``, tried again for a moment where Windows refuses it for another process's open handle."""
    deadline = time.monotonic() + _SHARING_RETRY_SECONDS
    while True:
        try:
            return operation()
        except PermissionError:
            if not windows or time.monotonic() >= deadline:
                raise
            time.sleep(_SHARING_RETRY_INTERVAL)


def registry_dir() -> Path:
    """This OS user's directory of runtime records."""
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return base / "mecha_ghidra" / "gui-runtimes"


def ensure_registry_dir(directory: Path) -> Path:
    """Create ``directory`` for its owner only, and refuse one that another user owns."""
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        status = directory.stat()
        if status.st_uid != os.getuid():
            raise PermissionError(f"the GUI runtime registry {directory} belongs to another user")
        if status.st_mode & 0o077:
            os.chmod(directory, 0o700)
    return directory


def project_key(gpr_file: str | os.PathLike[str]) -> str:
    """The project's key: the ``.gpr`` file's identity, or its real path where the disk has no inode numbers."""
    status = os.stat(gpr_file)
    if status.st_ino:
        material = f"inode:{status.st_dev}:{status.st_ino}"
    else:  # some network shares: the real path
        material = "path:" + os.path.normcase(os.path.realpath(gpr_file))
    return hashlib.sha256(material.encode()).hexdigest()[:32]


class FileLock:
    """An exclusive OS lock on one file, held until ``release`` or the end of the process.

    The descriptor is not inherited (PEP 446), so a child process never keeps
    the lock after this process ends.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    def try_acquire(self) -> bool:
        if self._fd is not None:
            return True
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._fd = fd
        return True

    def acquire(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while not self.try_acquire():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
        return True

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                with contextlib.suppress(OSError):
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@dataclass
class RuntimeRecord:
    """What a relay needs to reach and check a runtime."""

    runtime_id: str
    pid: int
    endpoint: str
    # None for a runtime started in the foreground without --auth-token-env: its listener is the
    # user's own HTTP server and takes requests without a token.
    token: str | None
    project_file: str
    mecha_version: str = __version__
    read_only: bool = False
    state: str = STARTING
    # The start-up error once it failed: {"type", "message", "hints"?, "details"?}.
    failure: dict[str, Any] | None = None
    log_file: str | None = None
    started_at: float = field(default_factory=time.time)
    format: int = REGISTRY_FORMAT

    @classmethod
    def from_json(cls, text: str) -> RuntimeRecord:
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("format") != REGISTRY_FORMAT:
            raise ValueError("unsupported GUI runtime record")
        known = set(cls.__dataclass_fields__)
        return cls(**{key: value for key, value in data.items() if key in known})

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=1, sort_keys=True)


class ProjectRegistry:
    """The registry files of one project."""

    def __init__(self, gpr_file: str | os.PathLike[str], directory: Path | None = None) -> None:
        self.directory = ensure_registry_dir(directory or registry_dir())
        self.key = project_key(gpr_file)
        self.project_file = os.path.realpath(gpr_file)

    def _path(self, suffix: str) -> Path:
        return self.directory / f"{self.key}{suffix}"

    @property
    def record_path(self) -> Path:
        return self._path(".json")

    @property
    def log_path(self) -> Path:
        return self._path(".log")

    def runtime_lock(self) -> FileLock:
        return FileLock(self._path(".lock"))

    def launch_lock(self) -> FileLock:
        return FileLock(self._path(".launch.lock"))

    def runtime_alive(self) -> bool:
        """Whether a runtime holds the project's lock (it is free when none is alive)."""
        probe = self.runtime_lock()
        if probe.try_acquire():
            probe.release()
            return False
        return True

    def read(self) -> RuntimeRecord | None:
        try:
            return RuntimeRecord.from_json(_retry_sharing(lambda: self.record_path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None

    def write(self, record: RuntimeRecord) -> None:
        """Replace the record at once: a reader sees the old record or the new one, never half of one.

        ``mkstemp`` creates the file for its owner only (0600), token included.
        """
        fd, temporary = tempfile.mkstemp(dir=self.directory, prefix=f".{self.key}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(record.to_json())
                handle.flush()
                os.fsync(handle.fileno())
            _retry_sharing(lambda: os.replace(temporary, self.record_path))
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise

    def remove(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            _retry_sharing(self.record_path.unlink)


# --------------------------------------------------------------------------- the runtime's side


class RuntimeRegistration:
    """This process as the project's runtime: it holds the lock and keeps its record current."""

    def __init__(self, registry: ProjectRegistry, lock: FileLock, launch_lock: FileLock | None = None) -> None:
        self.registry = registry
        self._lock = lock
        # Held from the claim until the record is written (a runtime in the foreground): a relay
        # that sees the runtime's lock taken must find its record too.
        self.launch_lock = launch_lock
        self.record: RuntimeRecord | None = None
        self.token = secrets.token_urlsafe(32)
        self.runtime_id = uuid.uuid4().hex
        self._closed = False
        self._write = threading.Lock()

    def publish(self, *, endpoint: str, token: str | None, read_only: bool, log_file: str | None) -> RuntimeRecord:
        """Write the record and let waiting relays in."""
        self.record = RuntimeRecord(
            runtime_id=self.runtime_id,
            pid=os.getpid(),
            endpoint=endpoint,
            token=token,
            project_file=self.registry.project_file,
            read_only=read_only,
            log_file=log_file,
        )
        self.registry.write(self.record)
        if self.launch_lock is not None:
            self.launch_lock.release()
            self.launch_lock = None
        return self.record

    def on_startup_end(self, state: str, failure: dict[str, Any] | None = None) -> None:
        """Relays read ``ready``, or ``failed`` with the reason."""
        with self._write:
            if self.record is None or self._closed:
                return
            self.record.state = READY if state == READY else FAILED
            if failure is not None:
                self.record.failure = failure
            self.registry.write(self.record)

    def close(self) -> None:
        """The runtime no longer serves its project (the user closed it): new relays start a new runtime."""
        with self._write:
            if self._closed:
                return
            self._closed = True
            record = self.registry.read()
            if record is not None and record.runtime_id == self.runtime_id:
                self.registry.remove()
            self._lock.release()


def claim_runtime(registry: ProjectRegistry, *, wait_for_launch: bool) -> RuntimeRegistration | None:
    """Take the project's runtime lock; None when another runtime holds it.

    A runtime started in the foreground takes the launch lock around the claim,
    as relays do, so it never races one that is starting a runtime; the
    detached runtime is started while its relay holds that lock.  ``publish``
    releases the launch lock once the record is written.
    """
    launch_lock = None
    if wait_for_launch:
        launch_lock = registry.launch_lock()
        if not launch_lock.acquire(LAUNCH_WAIT_SECONDS):
            raise TimeoutError(
                f"another process was still starting the Ghidra GUI runtime after {LAUNCH_WAIT_SECONDS:g} s"
            )
    lock = registry.runtime_lock()
    if not lock.try_acquire():
        if launch_lock is not None:
            launch_lock.release()
        return None
    registry.remove()  # a record the ended runtime left behind
    return RuntimeRegistration(registry, lock, launch_lock)


__all__ = [
    "FAILED",
    "LAUNCH_WAIT_SECONDS",
    "READY",
    "REGISTRY_FORMAT",
    "STARTING",
    "FileLock",
    "ProjectRegistry",
    "RuntimeRecord",
    "RuntimeRegistration",
    "claim_runtime",
    "ensure_registry_dir",
    "project_key",
    "registry_dir",
]
