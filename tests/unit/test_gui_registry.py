"""The per-user registry of GUI runtimes: liveness by file lock, the record, the launch lock (no JVM)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading
import time

import pytest

from mecha_ghidra import __version__
from mecha_ghidra.errors import MechaError
from mecha_ghidra.gui.registry import (
    READY,
    REGISTRY_FORMAT,
    ProjectRegistry,
    RuntimeRecord,
    claim_runtime,
    project_key,
    registry_dir,
)
from mecha_ghidra.gui.relay import locate_runtime
from tests.unit.gui_fakes import make_project

POSIX = os.name != "nt"
HOLD_LOCK = """
import sys, time
from pathlib import Path
from mecha_ghidra.gui.registry import ProjectRegistry
registry = ProjectRegistry(sys.argv[1], directory=Path(sys.argv[2]))
lock = registry.runtime_lock()
assert lock.try_acquire()
print("held", flush=True)
time.sleep(120)
"""


@pytest.fixture
def gpr(tmp_path):
    return make_project(tmp_path / "project")


@pytest.fixture
def registry(gpr, tmp_path):
    return ProjectRegistry(gpr, directory=tmp_path / "registry")


def record_for(registry: ProjectRegistry, **changes) -> RuntimeRecord:
    fields = {
        "runtime_id": "r1",
        "pid": os.getpid(),
        "endpoint": "http://127.0.0.1:1/mcp",
        "token": "secret-token",
        "project_file": registry.project_file,
    }
    fields.update(changes)
    return RuntimeRecord(**fields)


def test_registry_directory_is_per_user(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    directory = registry_dir()
    assert directory.parts[-2:] == ("mecha_ghidra", "gui-runtimes")
    assert tmp_path in directory.parents


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_registry_directory_and_record_are_for_the_owner_only(registry):
    registry.directory.chmod(0o755)
    again = ProjectRegistry(registry.project_file, directory=registry.directory)
    assert stat.S_IMODE(again.directory.stat().st_mode) == 0o700
    registry.write(record_for(registry))
    assert stat.S_IMODE(registry.record_path.stat().st_mode) == 0o600


def test_every_name_of_the_project_file_is_the_same_project(gpr, tmp_path):
    other = make_project(tmp_path / "other")
    assert project_key(gpr) != project_key(other)
    link = tmp_path / "link.gpr"
    try:
        link.symlink_to(gpr)
    except OSError:
        pytest.skip("no symlinks here")
    assert project_key(link) == project_key(gpr)
    assert project_key(gpr.parent / ".." / "project" / gpr.name) == project_key(gpr)


def test_file_lock_is_exclusive_and_released(registry):
    first, second = registry.runtime_lock(), registry.runtime_lock()
    assert first.try_acquire() and first.held
    assert first.try_acquire(), "acquiring a lock already held is a no-op"
    assert not second.try_acquire() and not second.acquire(0.1)
    assert registry.runtime_alive()
    first.release()
    assert not registry.runtime_alive()
    assert second.try_acquire()
    second.release()
    second.release()  # idempotent


def test_liveness_is_the_lock_of_a_living_process_not_a_pid(registry):
    """A runtime that is killed leaves its record and its pid behind; the OS drops only the lock."""
    holder = subprocess.Popen(
        [sys.executable, "-c", HOLD_LOCK, registry.project_file, str(registry.directory)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        registry.write(record_for(registry, pid=holder.pid))
        assert registry.runtime_alive()
        assert claim_runtime(registry, wait_for_launch=False) is None
    finally:
        holder.kill()
        holder.wait(10)
    deadline = time.monotonic() + 5
    while registry.runtime_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not registry.runtime_alive()
    assert registry.read().pid == holder.pid, "the stale record is still there: it must not be read as liveness"


def test_record_round_trip_and_bad_records(registry):
    assert registry.read() is None
    written = record_for(registry, read_only=True, log_file="/tmp/x.log")
    registry.write(written)
    read = registry.read()
    assert read == written
    assert (read.mecha_version, read.state, read.format) == (__version__, "starting", REGISTRY_FORMAT)
    assert not list(registry.directory.glob("*.tmp")), "the temporary file must be gone after the replace"
    registry.record_path.write_text('{"format": 1, "runtime_id": "old"}')
    assert registry.read() is None, "a record of another format is no record"
    registry.record_path.write_text("{ not json")
    assert registry.read() is None
    registry.remove()
    registry.remove()
    assert not registry.record_path.exists()


def test_claim_publish_and_close(registry):
    registry.write(record_for(registry, runtime_id="stale"))
    registration = claim_runtime(registry, wait_for_launch=True)
    assert registration is not None
    assert registry.read() is None, "the record a dead runtime left behind is cleaned up by the claim"
    assert registration.launch_lock is not None and registration.launch_lock.held
    assert not registry.launch_lock().try_acquire(), "relays wait until the record is written"
    assert claim_runtime(registry, wait_for_launch=False) is None

    record = registration.publish(
        endpoint="http://127.0.0.1:9/mcp", token=registration.token, read_only=False, log_file=None
    )
    assert registration.launch_lock is None
    probe = registry.launch_lock()
    assert probe.try_acquire()
    probe.release()
    assert registry.read() == record and record.pid == os.getpid() and len(record.token) >= 32

    registration.on_startup_end(READY)
    assert registry.read().state == "ready"
    registration.on_startup_end("failed", {"type": "STARTUP_FAILED", "message": "no display"})
    assert (registry.read().state, registry.read().failure["message"]) == ("failed", "no display")

    registration.close()
    assert registry.read() is None and not registry.runtime_alive()
    registration.on_startup_end(READY)  # ignored once closed
    assert registry.read() is None


def test_close_leaves_the_record_of_a_successor(registry):
    registration = claim_runtime(registry, wait_for_launch=False)
    registration.publish(endpoint="http://127.0.0.1:9/mcp", token="t", read_only=False, log_file=None)
    registry.write(record_for(registry, runtime_id="successor"))
    registration.close()
    assert registry.read().runtime_id == "successor"


class FakeProcess:
    def __init__(self, pid: int = 0, returncode: int | None = None):
        self.pid = pid or os.getpid()
        self.returncode = returncode

    def poll(self):
        return self.returncode


def test_locate_returns_the_live_runtime_without_starting_one(registry):
    lock = registry.runtime_lock()
    assert lock.try_acquire()
    registry.write(record_for(registry))
    launches = []
    try:
        located = locate_runtime(["--x"], registry, launch=lambda *args: launches.append(args))
    finally:
        lock.release()
    assert isinstance(located, RuntimeRecord) and located.runtime_id == "r1"
    assert launches == []


def test_a_live_runtime_whose_record_cannot_be_read_is_not_replaced(registry):
    """An older mecha_ghidra's runtime holds the same lock with a record of its own format."""
    lock = registry.runtime_lock()
    assert lock.try_acquire()
    registry.record_path.write_text('{"format": 1, "runtime_id": "v1", "pid": 1}')
    launches = []
    try:
        located = locate_runtime([], registry, launch=lambda *args: launches.append(args))
    finally:
        lock.release()
    assert isinstance(located, MechaError) and located.code == "RUNTIME_UNAVAILABLE"
    assert located.details["reason"] == "no_record" and "another mecha_ghidra version" in located.hint
    assert launches == [] and registry.record_path.exists(), "a second Ghidra on the same project must not start"


def test_locate_replaces_a_stale_record_and_starts_one_runtime(registry):
    registry.write(record_for(registry, runtime_id="stale", pid=1))
    held = []

    def launch(argv, launched_registry):
        assert launched_registry.read() is None, "the stale record must be gone before the launch"
        assert argv == ["--project-location", "x"]
        lock = launched_registry.runtime_lock()
        assert lock.try_acquire()
        held.append(lock)
        launched_registry.write(record_for(launched_registry, runtime_id="fresh"))
        return FakeProcess()

    try:
        located = locate_runtime(["--project-location", "x"], registry, launch=launch)
        assert isinstance(located, RuntimeRecord) and located.runtime_id == "fresh"
    finally:
        for lock in held:
            lock.release()


def test_concurrent_first_starts_make_one_runtime(registry):
    """The launch lock: two relays that start at the same time must not both start Ghidra."""
    held, launches, results = [], [], []

    def launch(argv, launched_registry):
        launches.append(threading.current_thread().name)
        time.sleep(0.2)  # the other relay arrives while this one is still starting the runtime
        lock = launched_registry.runtime_lock()
        assert lock.try_acquire()
        held.append(lock)
        launched_registry.write(record_for(launched_registry, runtime_id="only"))
        return FakeProcess()

    threads = [
        threading.Thread(target=lambda: results.append(locate_runtime([], registry, launch=launch)), name=f"relay-{n}")
        for n in range(3)
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        assert len(launches) == 1, launches
        assert [result.runtime_id for result in results] == ["only", "only", "only"]
    finally:
        for lock in held:
            lock.release()


def test_a_runtime_that_dies_before_registering_reports_its_log(registry):
    def launch(argv, launched_registry):
        launched_registry.log_path.write_text("starting\nValueError: GHIDRA_INSTALL_DIR is not set\n\n")
        return FakeProcess(pid=999_999, returncode=1)

    located = locate_runtime([], registry, launch=launch)
    assert isinstance(located, MechaError) and located.code == "STARTUP_FAILED"
    assert "GHIDRA_INSTALL_DIR is not set" in located.message
    assert located.details["log_file"] == str(registry.log_path)


def test_a_runtime_that_failed_to_start_reports_its_own_reason(registry):
    failure = {"type": "PROJECT_LOCKED", "message": "the project P is open in another process", "hints": ["close it"]}

    def launch(argv, launched_registry):
        launched_registry.write(record_for(launched_registry, pid=999_999, state="failed", failure=failure))
        return FakeProcess(pid=999_999, returncode=1)

    located = locate_runtime([], registry, launch=launch)
    assert isinstance(located, MechaError) and located.code == "PROJECT_LOCKED"
    assert "open in another process" in located.message and located.hint == "close it"


def test_a_launch_that_cannot_start_is_unavailable(registry):
    def launch(argv, launched_registry):
        raise OSError("no such interpreter")

    located = locate_runtime([], registry, launch=launch)
    assert isinstance(located, MechaError) and located.code == "RUNTIME_UNAVAILABLE"
    assert not registry.launch_lock().held
    probe = registry.launch_lock()
    assert probe.try_acquire(), "the launch lock must be released on every path"
    probe.release()
