"""Shared fixtures.  Tests under ``tests/runtime`` and ``tests/gui`` need a real Ghidra and are opt-in."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.fakes import FakeBackend

FIXTURE = Path(__file__).parent / "fixtures" / "ghidra" / "WinHelloCPP.exe"
RUNTIME_ENABLED = os.environ.get("GHIDRA_RUNTIME_VALIDATION") == "1"
GUI_ENABLED = os.environ.get("GHIDRA_GUI_VALIDATION") == "1"


def pytest_collection_modifyitems(config, items):
    skip_runtime = pytest.mark.skip(reason="real-Ghidra tests: set GHIDRA_RUNTIME_VALIDATION=1 and GHIDRA_INSTALL_DIR")
    skip_gui = pytest.mark.skip(reason="GUI tests: set GHIDRA_GUI_VALIDATION=1 (opens a Ghidra window)")
    for item in items:
        path = str(item.fspath)
        if f"{os.sep}tests{os.sep}runtime{os.sep}" in path and not RUNTIME_ENABLED:
            item.add_marker(skip_runtime)
        if f"{os.sep}tests{os.sep}gui{os.sep}" in path and not GUI_ENABLED:
            item.add_marker(skip_gui)


@pytest.fixture
def settings() -> Settings:
    return Settings(default_timeout=10.0, reply_deadline=5.0)


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture
def workspace(backend, settings):
    workspace = Workspace(backend, settings, JobRegistry())
    yield workspace
    workspace.shutdown()


@pytest.fixture
def session(workspace):
    job = workspace.start_open(OpenSpec(path="/bin/sample.exe"))
    assert job.done.wait(10), "open did not finish"
    assert job.result["status"] == "ok", job.result
    return workspace.resolve(None)


@pytest.fixture
def run(session, workspace):
    """Run a snippet on the session thread and return its envelope."""

    def run_code(code: str, *, timeout: float = 10.0, max_output_chars: int = 24_000) -> dict:
        job = workspace.jobs.create("execute", session.key)
        assert session.submit(job, session.execute(code, timeout=timeout, max_output_chars=max_output_chars), wait=10)
        assert job.done.wait(timeout + 20), "snippet did not finish"
        return job.result

    return run_code
