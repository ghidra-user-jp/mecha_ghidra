"""One real Ghidra for the whole run: a throwaway project with the analysed fixture open."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.conftest import FIXTURE, RUNTIME_ENABLED

HELLO = Path(__file__).parents[2] / "samples" / "hello.bin"


@pytest.fixture(scope="session")
def ghidra(tmp_path_factory):
    if not RUNTIME_ENABLED:
        pytest.skip("real-Ghidra tests are opt-in")
    from mecha_ghidra.runtime.headless import HeadlessBackend

    samples = tmp_path_factory.mktemp("samples")
    shutil.copy(FIXTURE, samples / "WinHelloCPP.exe")
    settings = Settings(
        project_location=tmp_path_factory.mktemp("project"), project_name="runtime", default_timeout=60.0
    )
    backend = HeadlessBackend(settings)
    backend.start()
    workspace = Workspace(backend, settings, JobRegistry())
    yield type("Ghidra", (), {"backend": backend, "workspace": workspace, "settings": settings, "samples": samples})
    workspace.shutdown()
    backend.shutdown()


@pytest.fixture(scope="session")
def opened(ghidra):
    job = ghidra.workspace.start_open(OpenSpec(path=str(ghidra.samples / "WinHelloCPP.exe")))
    assert job.done.wait(600), "import and analysis did not finish"
    assert job.result["status"] == "ok", job.result
    return job.result


@pytest.fixture
def session(ghidra, opened):
    return ghidra.workspace.resolve("/WinHelloCPP.exe")


@pytest.fixture
def run(ghidra, session):
    def run_code(code: str, *, timeout: float = 60.0, max_output_chars: int = 200_000) -> dict:
        job = ghidra.workspace.jobs.create("execute", session.key)
        assert session.submit(job, session.execute(code, timeout=timeout, max_output_chars=max_output_chars), wait=30)
        assert job.done.wait(timeout + 60), "snippet did not finish"
        return job.result

    return run_code


@pytest.fixture
def value(run):
    """Run a snippet that must succeed and return its result."""

    def result_of(code: str, **options):
        result = run(code, **options)
        assert result["status"] == "ok", result.get("error")
        return result["result"]

    return result_of
