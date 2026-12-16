"""Opening, listing and closing programs through the workspace."""

from __future__ import annotations

import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.backend import Capabilities, OpenSpec
from mecha_ghidra.runtime.jobs import Job, JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.fakes import FakeBackend, wait_until


def open_program(workspace, path="/bin/sample.exe", **spec):
    job = workspace.start_open(OpenSpec(path=path, **spec))
    assert job.done.wait(10)
    return job


def test_open_analyzes_saves_and_returns_the_card(workspace, backend):
    job = open_program(workspace)
    card = job.result
    assert card["status"] == "ok"
    assert card["program"] == "/sample.exe"
    assert card["analysis"] == "completed"
    assert card["analyzed"] is True
    assert card["imported"] is True
    assert card["current"] is True
    assert backend.files["/sample.exe"].saved == 1


def test_open_again_reuses_the_session(workspace):
    open_program(workspace)
    session = workspace.resolve(None)
    again = open_program(workspace).result
    assert again["already_open"] is True
    assert again["analysis"] == "already_analyzed"
    assert workspace.resolve(None) is session


def test_open_without_analysis(workspace):
    card = open_program(workspace, analyze=False).result
    assert card["analysis"] == "skipped"
    assert card["analyzed"] is False


def test_open_failure_is_an_error_result(workspace):
    result = open_program(workspace, path="/bin/missing.bin").result
    assert result["status"] == "error"
    assert result["error"]["type"] == "PROGRAM_NOT_FOUND"
    assert result["error"]["hints"]


def test_cancelling_an_analysis(settings):
    backend = FakeBackend(analysis_seconds=30)
    workspace = Workspace(backend, settings, JobRegistry())
    try:
        job = workspace.start_open(OpenSpec(path="/bin/slow.exe"))
        assert wait_until(lambda: job.phase == "analyzing")
        assert workspace.list()["current"] is None
        session = workspace.resolve("/slow.exe")
        assert session.busy_with()["kind"] == "open_program"
        job.cancel("cancelled")
        assert job.done.wait(10)
        assert job.result["status"] == "cancelled"
        assert backend.files["/slow.exe"].analyzed is False
    finally:
        workspace.shutdown()


def test_gui_backend_reports_an_unanalysed_program(settings):
    backend = FakeBackend(capabilities=Capabilities(import_files=False, analyze=False, save_on_close=False, gui=True))
    workspace = Workspace(backend, settings, JobRegistry())
    try:
        card = open_program(workspace).result
        assert card["analysis"] == "not_analyzed"
        assert "Auto Analyze" in card["hint"]
        with pytest.raises(MechaError) as raised:
            workspace.close(None, True)
        assert raised.value.code == "GUI_UNSUPPORTED"
        closed = workspace.close(None, None)
        assert closed["saved"] is False
        assert backend.files["/sample.exe"].saved == 0
    finally:
        workspace.shutdown()


def test_list_shows_programs_files_and_backend(workspace):
    open_program(workspace)
    open_program(workspace, path="/bin/second.exe")
    listing = workspace.list()
    assert listing["status"] == "ok"
    assert listing["current"] == "/second.exe"
    assert [entry["program"] for entry in listing["programs"]] == ["/sample.exe", "/second.exe"]
    assert all(item["open"] for item in listing["project_files"])
    assert listing["backend"] == "fake"


def test_close_saves_by_default_and_moves_current(workspace, backend):
    open_program(workspace)
    open_program(workspace, path="/bin/second.exe")
    backend.files["/second.exe"].changed = True
    closed = workspace.close("second.exe", None)
    assert closed == {"status": "ok", "closed": "/second.exe", "saved": True, "current": "/sample.exe"}
    assert backend.files["/second.exe"].closed is True


def test_close_without_saving_says_changes_were_discarded(workspace, backend):
    open_program(workspace)
    backend.files["/sample.exe"].changed = True
    closed = workspace.close(None, False)
    assert closed["saved"] is False
    assert "discarded" in closed["note"]
    with pytest.raises(MechaError):
        workspace.resolve(None)


def test_no_autosave_setting(backend):
    workspace = Workspace(backend, Settings(autosave=False), JobRegistry())
    try:
        open_program(workspace)
        backend.files["/sample.exe"].changed = True
        assert workspace.close(None, None)["saved"] is False
    finally:
        workspace.shutdown()


def test_program_closed_behind_our_back_is_forgotten(workspace, backend):
    open_program(workspace)
    backend.files["/sample.exe"].closed = True
    with pytest.raises(MechaError) as raised:
        workspace.resolve(None)
    assert "no longer open" in raised.value.message
    assert workspace.sessions == {}


def test_a_forgotten_program_ends_its_decompiler(workspace, backend):
    """Nothing but ``dispose`` ends a decompiler's native process, and a tab closed in Ghidra skips ``close``."""
    open_program(workspace)
    session = workspace.resolve(None)
    disposed = []
    session.db._decompiler._interface = type("Interface", (), {"dispose": lambda self: disposed.append(True)})()
    backend.files["/sample.exe"].closed = True
    with pytest.raises(MechaError):
        workspace.resolve(None)
    assert wait_until(lambda: disposed == [True])


def test_closed_session_releases_variables_even_while_results_are_retained(workspace, session, run):
    import gc
    import weakref

    assert run("class Data: pass\nlarge = Data()")["status"] == "ok"
    ref = weakref.ref(session.namespace["large"])
    assert workspace.close(None, False)["status"] == "ok"
    gc.collect()
    assert ref() is None
    assert not session.namespaces


def test_close_cannot_affect_a_replacement_at_the_same_path(workspace):
    open_program(workspace)
    old = workspace.select(None)
    workspace.close(None, False)
    open_program(workspace)
    new = workspace.resolve(None)
    assert new is not old.session
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.close_session(old, False, None)
    assert workspace.resolve(None) is new


def test_first_client_cannot_claim_a_program_being_discarded(workspace, backend, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    open_program(workspace, "/a")
    open_program(workspace, "/b")
    started, release = threading.Event(), threading.Event()
    close = backend.close

    def waiting(handle, *, save):
        started.set()
        assert release.wait(5)
        close(handle, save=save)

    monkeypatch.setattr(backend, "close", waiting)
    with ThreadPoolExecutor() as pool:
        closing = pool.submit(workspace.close, None, False, "client-a")
        try:
            assert started.wait(3)
            with pytest.raises(MechaError, match="BUSY"):
                workspace.resolve(None, "client-b")
            assert workspace.resolve("/a", "client-b").key == "/a"
            assert workspace.visible_keys("client-b") == ["/a"]
        finally:
            release.set()
        assert closing.result(timeout=5)["closed"] == "/b"


def test_a_departed_client_closes_what_it_opened_and_leaves_the_servers_own_programs(workspace, backend):
    open_program(workspace)  # without an owner, as --open does
    own = workspace.start_open(OpenSpec(path="/bin/own.exe"), Job("open_program", None, owner="client-a"))
    assert own.done.wait(10)
    session = workspace.resolve("/sample.exe", "client-a")
    session.namespaces["client-a"] = {"kept": 1}
    workspace.release_client("client-a")
    assert backend.files["/own.exe"].closed and "/own.exe" not in workspace.sessions
    assert workspace.sessions["/sample.exe"] is session and not backend.files["/sample.exe"].closed
    assert "client-a" not in session.namespaces and "client-a" not in workspace._leases.by_owner
    assert workspace.resolve(None, "client-b") is session, "the next client still finds the --open program"


def test_shutdown_saves_changed_programs(backend, settings):
    workspace = Workspace(backend, settings, JobRegistry())
    open_program(workspace)
    backend.files["/sample.exe"].changed = True
    saved_before = backend.files["/sample.exe"].saved
    workspace.shutdown()
    assert backend.files["/sample.exe"].saved == saved_before + 1
    assert backend.files["/sample.exe"].closed is True


def test_close_preserves_dirty_session_after_save_failure(workspace, backend, monkeypatch):
    open_program(workspace)
    session = workspace.resolve(None)
    session.program.changed = True

    def failed_save(*args):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(backend, "save", failed_save)
        with pytest.raises(OSError, match="disk full"):
            workspace.close(session.key, True)
    assert workspace.resolve(session.key) is session and session.program.changed
    assert workspace.close(session.key, True)["saved"]


def test_explicit_path_never_matches_another_folder(workspace):
    open_program(workspace)
    for path in ("/wrong/sample.exe", "wrong/sample.exe"):
        with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
            workspace.close(path, False)
    assert workspace.resolve("sample.exe").key == "/sample.exe"


def test_concurrent_aliases_share_one_handle(workspace, backend, monkeypatch):
    import threading

    entered, release = threading.Event(), threading.Event()
    original = backend.open_program
    handles = []

    def delayed_open(*args):
        entered.set()
        assert release.wait(5)
        handle = original(*args)
        handles.append(handle)
        return handle

    monkeypatch.setattr(backend, "open_program", delayed_open)
    absolute = workspace.start_open(OpenSpec("/sample.exe"))
    assert entered.wait(5)
    name = workspace.start_open(OpenSpec("sample.exe"))
    release.set()
    for job in (absolute, name):
        assert job.done.wait(5) and job.result["status"] == "ok"
    assert len(handles) == 1
    workspace.close("sample.exe", False)
    assert not backend.is_open(handles[0])


def test_import_lookup_reaches_files_beyond_the_listing_limit(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from mecha_ghidra.gui.backend import GuiBackend
    from mecha_ghidra.runtime.headless import HeadlessBackend
    from mecha_ghidra.runtime.paths import file_sha256
    from mecha_ghidra.runtime.project import MAX_PROJECT_FILES

    binary = tmp_path / "local.bin"
    binary.write_bytes(b"sample")
    digest = file_sha256(binary)

    def project_file(index):
        return SimpleNamespace(
            getName=lambda: f"file{index}",
            getFileID=lambda: str(index),
            getPathname=lambda: f"/nested/file{index}",
            getContentType=lambda: "Program",
            isVersioned=lambda: False,
            getMetadata=lambda: {"Executable SHA256": digest if index == MAX_PROJECT_FILES else "other"},
        )

    files = [project_file(i) for i in range(MAX_PROJECT_FILES + 1)]
    folder = SimpleNamespace(getFiles=lambda: files, getFolders=list)
    data = SimpleNamespace(getRootFolder=lambda: folder, getFile=lambda _: None)
    project = SimpleNamespace(getProjectData=lambda: data)
    headless = HeadlessBackend(Settings())
    headless.project = project
    gui = GuiBackend(Settings(backend="gui", project_location=tmp_path / "project.gpr"))
    monkeypatch.setattr(gui, "_active", lambda: project)
    monkeypatch.setattr(gui, "_tabs", set)
    for backend in (headless, gui):
        assert len(backend.project_files()) == MAX_PROJECT_FILES
        assert backend.locate(OpenSpec(str(binary))).key == files[-1].getPathname()
        with pytest.raises(MechaError, match="PROGRAM_NOT_FOUND"):
            backend.locate(OpenSpec("/wrong/file0"))


def test_import_options_are_checked_before_limiting_duplicate_matches(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from mecha_ghidra.gui.backend import GuiBackend
    from mecha_ghidra.runtime.headless import HeadlessBackend
    from mecha_ghidra.runtime.paths import file_sha256
    from mecha_ghidra.runtime.project import MAX_IMPORT_MATCHES

    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"same content")
    digest = file_sha256(binary)

    def copy(key, language):
        return SimpleNamespace(
            getContentType=lambda: "Program",
            getPathname=lambda: key,
            getFileID=lambda: key,
            getMetadata=lambda: {"Executable SHA256": digest, "Language ID": language},
        )

    files = [copy(f"/copy{i}", "other") for i in range(MAX_IMPORT_MATCHES)]
    files.append(copy("/requested", "x86:LE:32:default"))
    folder = SimpleNamespace(getFiles=lambda: files, getFolders=list)
    data = SimpleNamespace(getRootFolder=lambda: folder, getFile=lambda _: None)
    project = SimpleNamespace(getProjectData=lambda: data)
    headless = HeadlessBackend(Settings())
    headless.project = project
    gui = GuiBackend(Settings(backend="gui", project_location=tmp_path / "project.gpr"))
    monkeypatch.setattr(gui, "_active", lambda: project)

    assert headless.locate(OpenSpec(str(binary), language="x86:LE:32:default")).key == "/requested"
    for backend in (headless, gui):
        with pytest.raises(MechaError, match="AMBIGUOUS_IMPORT") as error:
            backend.locate(OpenSpec(str(binary)))
        assert error.value.details["candidates"] == sorted(item.getPathname() for item in files[:-1])


def test_cancel_stops_hashing_before_the_next_chunk():
    from io import BytesIO
    from unittest.mock import Mock

    from mecha_ghidra.runtime.paths import file_sha256

    stream = BytesIO(bytes(3 << 20))
    path = Mock()
    path.open.return_value = stream
    offsets = []

    def cancel():
        offsets.append(stream.tell())
        if stream.tell():
            raise ExecutionInterrupted()

    with pytest.raises(ExecutionInterrupted):
        file_sha256(path, check_cancelled=cancel)
    assert offsets == [0, 1 << 20]


@pytest.mark.parametrize("gui", [False, True])
def test_cancel_stops_looking_for_duplicate_imports(workspace, backend, tmp_path, monkeypatch, gui):
    from types import SimpleNamespace

    from mecha_ghidra.gui.backend import GuiBackend
    from mecha_ghidra.runtime.headless import HeadlessBackend
    from mecha_ghidra.runtime.paths import file_sha256

    binary = tmp_path / "duplicate.bin"
    binary.write_bytes(b"content")
    digest = file_sha256(binary)
    seen = []
    job = Job("open_program", None, owner="client")

    def metadata():
        seen.append(True)
        job.cancel()
        return {"Executable SHA256": digest}

    item = SimpleNamespace(
        getContentType=lambda: "Program", getPathname=lambda: "/copy", getFileID=lambda: "id", getMetadata=metadata
    )
    folder = SimpleNamespace(getFiles=lambda: [item] * 90, getFolders=list)
    data = SimpleNamespace(getRootFolder=lambda: folder, getFile=lambda _: None)
    project = SimpleNamespace(getProjectData=lambda: data)
    if gui:
        lookup = GuiBackend(Settings(backend="gui", project_location=tmp_path / "project.gpr"))
        monkeypatch.setattr(lookup, "_active", lambda: project)
    else:
        lookup = HeadlessBackend(Settings())
        lookup.project = project
    monkeypatch.setattr(backend, "locate", lookup.locate)
    workspace.start_open(OpenSpec(str(binary)), job)
    assert job.done.wait(5) and job.result["status"] == "cancelled"
    assert len(seen) == 1 and not workspace._leases._selected_at
