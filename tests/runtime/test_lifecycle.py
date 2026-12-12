"""Import, re-open, architecture selection, path policy and analysis cancellation on a real Ghidra."""

from __future__ import annotations

import shutil

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.runtime.conftest import HELLO


def open_with(workspace, **spec) -> dict:
    job = workspace.start_open(OpenSpec(**spec))
    assert job.done.wait(600)
    return job.result


def test_the_same_file_is_not_imported_twice(ghidra, opened, tmp_path):
    copy = tmp_path / "renamed-copy.exe"
    shutil.copy(ghidra.samples / "WinHelloCPP.exe", copy)
    again = open_with(ghidra.workspace, path=str(copy))  # same bytes under another name and path
    assert again["status"] == "ok" and again["program"] == "/WinHelloCPP.exe"
    assert again.get("already_open") is True and "imported" not in again
    assert [item["path"] for item in ghidra.backend.project_files()].count("/WinHelloCPP.exe") == 1
    by_project_path = open_with(ghidra.workspace, path="/WinHelloCPP.exe")
    assert by_project_path["already_open"] is True
    assert ghidra.backend.locate(OpenSpec(path="WinHelloCPP.exe")).key == "/WinHelloCPP.exe"


def test_listing_names_the_project_and_its_files(ghidra, opened):
    listing = ghidra.workspace.list()
    assert listing["backend"] == "headless" and listing["current"]
    entry = next(item for item in listing["programs"] if item["program"] == "/WinHelloCPP.exe")
    assert entry["analyzed"] is True and entry["function_count"] > 200
    assert {"path": "/WinHelloCPP.exe", "type": "Program", "open": True} in listing["project_files"]
    assert listing["shared_project"] == {"configured": False} and listing["bsim"] == {"configured": False}


def test_missing_file_and_import_roots(ghidra, tmp_path):
    missing = open_with(ghidra.workspace, path=str(tmp_path / "nope.bin"))
    assert missing["status"] == "error" and missing["error"]["type"] == "PROGRAM_NOT_FOUND"
    restricted = Settings(
        project_location=ghidra.backend.project_dir, project_name="runtime", import_roots=(tmp_path / "allowed",)
    )
    (tmp_path / "allowed").mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"\x00" * 64)
    backend = type(ghidra.backend).__new__(type(ghidra.backend))
    backend.__dict__.update(ghidra.backend.__dict__)
    backend.settings = restricted
    with pytest.raises(MechaError) as refused:
        backend.locate(OpenSpec(path=str(outside)))
    assert refused.value.code == "PATH_NOT_ALLOWED"


@pytest.mark.skipif(not HELLO.is_file(), reason="samples/hello.bin (universal Mach-O) is not in this checkout")
def test_universal_binary_reports_the_other_architecture(ghidra):
    card = open_with(ghidra.workspace, path=str(HELLO), analyze=False)
    try:
        assert card["status"] == "ok" and card["format"] == "Mac OS X Mach-O" and card["analysis"] == "skipped"
        assert card["language"].startswith("x86:LE:64")
        assert any(other.startswith("AARCH64") for other in card["other_architectures"])
        assert "language=" in card["architecture_note"]
        arm = open_with(ghidra.workspace, path=str(HELLO), language="AARCH64:LE:64:AppleSilicon", analyze=False)
        assert arm["status"] == "ok" and arm["language"].startswith("AARCH64") and arm["program"] != card["program"]
        ghidra.workspace.close(arm["program"], False)
    finally:
        ghidra.workspace.close(card["program"], False)
        ghidra.workspace.resolve("/WinHelloCPP.exe")


def test_a_cancelled_analysis_is_not_marked_analysed(ghidra, tmp_path):
    copy = tmp_path / "to-cancel.exe"
    data = bytearray((ghidra.samples / "WinHelloCPP.exe").read_bytes())
    data[-1] ^= 0xFF  # different hash, so it is imported as a new program
    copy.write_bytes(bytes(data))
    workspace = Workspace(ghidra.backend, ghidra.settings, JobRegistry())
    job = workspace.start_open(OpenSpec(path=str(copy)))
    for _ in range(600):
        if job.phase == "analyzing" or job.done.is_set():
            break
        job.done.wait(0.05)
    job.cancel("cancelled")
    assert job.done.wait(120)
    try:
        if job.result["status"] == "ok":
            pytest.skip("analysis finished before the cancel arrived")
        assert job.result["status"] == "cancelled"
        with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
            workspace.resolve(None)
        assert job.program not in workspace.sessions
        reopened = open_with(workspace, path=job.program, analyze=False)
        assert reopened["status"] == "ok" and not reopened.get("imported")
        session = workspace.resolve(job.program)
        assert ghidra.backend.describe(session.handle)["analyzed"] is False
        assert session.handle.program.getCurrentTransactionInfo() is None
    finally:
        workspace.shutdown()


def test_restart_reopens_without_importing(ghidra, opened):
    from mecha_ghidra.runtime.headless import program_is_analyzed

    domain_file = ghidra.backend.project.getProjectData().getFile("/WinHelloCPP.exe")
    metadata = domain_file.getMetadata()
    assert str(metadata.get("Executable SHA256")) == opened["sha256"]
    assert str(metadata.get("Analyzed")) == "true"  # the analysis was saved with the import
    assert program_is_analyzed(ghidra.workspace.resolve("/WinHelloCPP.exe").handle.program)


def test_opening_the_project_leaves_the_users_ghidra_preferences_alone(ghidra, opened):
    from ghidra.framework.preferences import Preferences

    project = str(ghidra.backend.project_dir / ghidra.backend.project_name)
    for key in ("LastOpenedProject", "RecentProjects"):
        assert project not in str(Preferences.getProperty(key) or ""), key


def test_recovery_after_a_disconnect_save_error_can_discard_edits(ghidra, tmp_path, monkeypatch):
    binary = tmp_path / "disconnect-recovery.bin"
    binary.write_bytes(b"Test disconnect with a transient save failure.")
    backend = ghidra.backend
    workspace = Workspace(backend, ghidra.settings, JobRegistry())

    def acquire(client, spec):
        job = workspace.jobs.create("open_program", spec.path)
        job.owner = client
        workspace.start_open(spec, job)
        assert job.done.wait(60) and job.result["status"] == "ok", job.result
        return workspace.resolve(None, client)

    def run(client, session, code):
        job = workspace.jobs.create("execute", session.key)
        job.owner = client
        assert session.submit(job, session.execute(code, timeout=15, max_output_chars=500), wait=2)
        assert job.done.wait(30) and job.result["status"] == "ok", job.result
        return job.result

    try:
        owner = workspace.client("one")
        spec = OpenSpec(str(binary), analyze=False, language="x86:LE:32:default", loader="BinaryLoader")
        session = acquire(owner, spec)
        key = session.key
        assert run(owner, session, "private = 7\ndb.set_comment(0, 'discard me')")["unsaved"]

        def fail(*args):
            raise MechaError("SAVE_REFUSED", "transient save failure")

        with monkeypatch.context() as patch:
            patch.setattr(type(backend), "save", fail)
            workspace.release_client(owner.id)
        replacement = workspace.client(owner.id)
        assert acquire(replacement, OpenSpec(key, analyze=False)) is session
        assert run(replacement, session, "'private' in globals(), db.comments(0)")["result"] == [
            False,
            {"eol": "discard me"},
        ]
        assert "discarded" in workspace.close(None, False, replacement)["note"]
    finally:
        workspace.shutdown()

    workspace = Workspace(backend, ghidra.settings, JobRegistry())
    try:
        reader = workspace.client("reader")
        reopened = acquire(reader, OpenSpec(key, analyze=False))
        assert run(reader, reopened, "db.comments(0)")["result"] == {}
    finally:
        workspace.shutdown()
