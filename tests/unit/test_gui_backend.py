"""The GUI backend without a JVM: command-line routing, what the backend refuses, the API it adds."""

from __future__ import annotations

import inspect
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from mecha_ghidra import cli
from mecha_ghidra.api.gui import Gui
from mecha_ghidra.config import Settings
from mecha_ghidra.docs.digest import NOTES, build_digest, public_members
from mecha_ghidra.docs.index import SearchIndex, recipe_requirements, recipe_sources, split_recipe
from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.gui import backend as gui
from mecha_ghidra.gui import context as gui_context
from mecha_ghidra.gui import edt as swing
from mecha_ghidra.gui import relay as relay_module
from mecha_ghidra.gui import runtime as runtime_module
from mecha_ghidra.gui.backend import GUI_CAPABILITIES, GuiBackend
from mecha_ghidra.gui.readiness import native_project_location
from mecha_ghidra.gui.registry import ProjectRegistry
from mecha_ghidra.gui.write import WriteBoundary, _SwingEdt
from mecha_ghidra.runtime.backend import Backend, OpenSpec, ProgramHandle
from mecha_ghidra.runtime.jobs import Job, JobRegistry
from mecha_ghidra.runtime.session import ProgramSession, Workspace
from mecha_ghidra.server.tools import build_tools
from tests.fakes import FakeBackend, FakeMonitor
from tests.unit.gui_fakes import GUI, FakeEdt, FakeProgram, home_environment, make_project


@pytest.fixture
def gpr(tmp_path, monkeypatch):
    for name, value in home_environment(tmp_path / "home").items():
        monkeypatch.setenv(name, value)
    return make_project(tmp_path / "project", "Sample")


@pytest.fixture
def routed(monkeypatch):
    """Record which role ``serve_gui`` picks instead of starting a relay or a Ghidra."""
    calls: list[tuple] = []
    monkeypatch.setattr(
        relay_module,
        "run_relay",
        lambda settings, registry, argv: calls.append(("relay", settings, registry, argv)) or 0,
    )
    monkeypatch.setattr(
        runtime_module,
        "run_runtime",
        lambda settings, registry, *, detached: calls.append(("runtime", settings, registry, detached)) or 0,
    )
    return calls


# --------------------------------------------------------------------------- command line


def test_stdio_is_a_relay_and_http_is_the_runtime(gpr, routed):
    stdio = Settings(backend="gui", project_location=gpr, read_only=True, open_paths=("/a.exe",), default_timeout=30.0)
    assert runtime_module.serve_gui(stdio) == 0
    role, settings, registry, argv = routed.pop()
    assert role == "relay" and settings is stdio
    assert registry.project_file == str(gpr.resolve())
    # What the relay starts when no runtime is alive: an HTTP runtime for the same project and limits.
    assert argv[:6] == ["--backend", "gui", "--transport", "http", "--project-location", str(gpr.resolve())]
    assert "--read-only" in argv and argv[argv.index("--open") + 1] == "/a.exe"
    assert argv[argv.index("--default-timeout") + 1] == "30"
    assert not {"--host", "--port", "--path", "--auth-token-env"} & set(argv), "the relay's own listener stays out"

    http = Settings(backend="gui", transport="http", project_location=gpr.parent, project_name="Sample")
    assert runtime_module.serve_gui(http) == 0
    role, settings, registry, detached = routed.pop()
    assert (role, detached) == ("runtime", False)
    assert registry.key == ProjectRegistry(gpr).key, "a directory plus a name is the same project as its .gpr"


def test_the_detached_entry_is_the_runtime_with_the_relays_arguments(gpr, routed, monkeypatch):
    monkeypatch.setattr(relay_module, "kept_by_a_client_job", lambda: False)
    monkeypatch.setattr(cli, "configure_logging", lambda level: None)
    argv = runtime_module.runtime_arguments(Settings(backend="gui", project_location=gpr, max_output_chars=5000), gpr)
    assert runtime_module.main(argv) == 0
    role, settings, _registry, detached = routed.pop()
    assert (role, detached) == ("runtime", True)
    assert settings.gui and settings.transport == "http" and settings.max_output_chars == 5000
    assert settings.project_location == gpr


def test_detached_runtime_exits_when_the_client_job_would_end_it(monkeypatch):
    monkeypatch.setattr(relay_module, "kept_by_a_client_job", lambda: True)
    with pytest.raises(SystemExit) as stopped:
        runtime_module._exit_if_kept_by_a_client_job()
    assert stopped.value.code == relay_module.EXIT_KEPT_BY_CLIENT_JOB


def test_the_gui_backend_never_creates_a_project(tmp_path, routed, capsys):
    assert runtime_module.serve_gui(Settings(backend="gui")) == 2
    assert "--project-location" in capsys.readouterr().err
    missing = Settings(backend="gui", project_location=tmp_path / "nowhere" / "X.gpr")
    assert runtime_module.serve_gui(missing) == 2
    assert "creates none" in capsys.readouterr().err
    assert not (tmp_path / "nowhere").exists() and routed == []


def test_bsim_settings_are_dropped_with_a_warning(gpr, routed, caplog):
    from mecha_ghidra.config import BsimSettings

    settings = Settings(backend="gui", project_location=gpr, bsim=BsimSettings(url="file:/x"))
    with caplog.at_level("WARNING"):
        runtime_module.serve_gui(settings)
    assert routed[-1][1].bsim is None and "no effect" in caplog.text


def test_cli_main_hands_the_gui_backend_to_serve_gui(gpr, monkeypatch):
    seen = {}
    monkeypatch.setattr(runtime_module, "serve_gui", lambda settings: seen.setdefault("settings", settings) and 7)
    monkeypatch.setattr(cli, "_exit_now", lambda code: seen.setdefault("code", code))
    monkeypatch.setattr(cli, "configure_logging", lambda level: None)
    cli.main(["--backend", "gui", "--project-location", str(gpr)])
    assert seen["settings"].gui and seen["settings"].transport == "stdio" and seen["code"] == 7


def test_a_second_runtime_for_the_same_project_is_refused_before_anything_starts(gpr, caplog):
    registry = ProjectRegistry(gpr)
    lock = registry.runtime_lock()
    assert lock.try_acquire()
    try:
        settings = Settings(backend="gui", transport="http", project_location=gpr)
        with caplog.at_level("ERROR"):
            assert runtime_module.run_runtime(settings, registry, detached=True) == 1
        assert "already running" in caplog.text
        assert "jpype" not in sys.modules or not sys.modules["jpype"].isJVMStarted()
    finally:
        lock.release()


def test_project_locations_are_read_as_paths_of_this_os():
    assert native_project_location("/C:/Users/me/projects", windows=True) == "C:/Users/me/projects"
    assert native_project_location("/home/me/projects", windows=True) == "/home/me/projects"
    assert native_project_location("/C:/Users/me", windows=False) == "/C:/Users/me"


def test_gui_helpers_need_no_jvm():
    """Stage texts, dialog titles and posted work are asked about while the JVM is still starting."""
    from mecha_ghidra.gui.edt import is_edt_busy, modal_dialog_titles, plain_text
    from mecha_ghidra.gui.launch import PROJECT_LOCKED, GuiLaunch, LaunchFailure
    from mecha_ghidra.gui.readiness import DialogAwareDeadline, PostedWork, Stages

    assert modal_dialog_titles() == []
    assert plain_text("<html><b>Analyze?</b><br>a &lt; b &amp;&nbsp;c</html>") == "Analyze? a < b & c"
    assert not is_edt_busy(MechaError("OTHER", "x")) and is_edt_busy(MechaError("GUI_BUSY", "x"))

    launch = GuiLaunch(None, project_dir=__import__("pathlib").Path("/p"), project_name="P")
    seen: list[str] = []
    stages = Stages(seen.append, launch)
    stages.enter("starting the JVM for the Ghidra GUI")
    assert stages.refresh() == [] and seen == ["starting the JVM for the Ghidra GUI"], "reported once, not per poll"
    assert launch.abort() is True and launch.failure is None
    locked = LaunchFailure("project lock", "the project P is open in another process", PROJECT_LOCKED).error()
    assert locked.code == "PROJECT_LOCKED" and locked.details == {"stage": "project lock"} and locked.hint
    assert LaunchFailure("display", "no display").error().code == "STARTUP_FAILED"

    work = PostedWork()
    assert work.begin() and work.running and not work.abandon(), "work that began cannot be given up"
    work.end()
    assert work.done and not work.running
    given_up = PostedWork()
    assert given_up.abandon() and not given_up.begin(), "work given up before its turn does nothing"
    deadline = DialogAwareDeadline(0.05)
    assert not deadline.expired()
    time.sleep(0.08)
    assert deadline.expired()


# --------------------------------------------------------------------------- the backend


@pytest.fixture
def backend(gpr):
    return GuiBackend(Settings(backend="gui", project_location=gpr))


def test_gui_backend_implements_the_protocol_and_declares_what_it_cannot_do(backend, gpr):
    for name, member in inspect.getmembers(Backend, inspect.isfunction):
        assert callable(getattr(backend, name, None)), f"GuiBackend.{name} is missing"
    assert backend.capabilities is GUI_CAPABILITIES == GUI
    assert (backend.project_dir, backend.project_name) == (gpr.parent, "Sample")
    assert backend.launch.gpr_path == gpr
    handle = ProgramHandle(key="/a.exe", name="a.exe", program=FakeProgram())
    for refused in (lambda: backend.analyze(handle, None), lambda: backend.rollback_open_transaction(handle)):
        with pytest.raises(MechaError) as raised:
            refused()
        assert raised.value.code == "GUI_UNSUPPORTED" and raised.value.hint
    assert backend.open_transaction(handle) is None
    assert backend.is_open(handle) is False, "a handle this backend did not bind is not open"
    assert backend.status() == {"backend": "gui", "project": str(gpr.parent / "Sample"), "gui": {"ready": False}}
    backend.shutdown()
    assert backend.gone
    with pytest.raises(MechaError):
        GuiBackend(Settings(backend="gui"))


def test_gzf_lookup_distinguishes_the_archive_from_its_binary(backend, tmp_path, monkeypatch):
    from mecha_ghidra.runtime.backend import GZF_SHA256

    binary, archive = tmp_path / "original.bin", tmp_path / "saved.gzf"
    binary.write_bytes(b"original")
    archive.write_bytes(b"packed")
    original_hash, packed_hash = gui.file_sha256(binary), gui.file_sha256(archive)

    def item(path, metadata):
        return SimpleNamespace(
            getPathname=lambda: path,
            getFileID=lambda: path,
            getContentType=lambda: "Program",
            getMetadata=lambda: metadata,
        )

    original = item("/original", {"Executable SHA256": original_hash})
    saved = item("/saved", {"Executable SHA256": original_hash, GZF_SHA256: packed_hash})
    folder = SimpleNamespace(getFiles=lambda: [saved, original], getFolders=list)
    data = SimpleNamespace(getRootFolder=lambda: folder, getFile=lambda _: None)
    monkeypatch.setattr(backend, "_active", lambda: SimpleNamespace(getProjectData=lambda: data))
    assert backend.locate(OpenSpec(str(binary))).key == "/original"
    target = backend.locate(OpenSpec(str(archive)))
    assert (target.key, target.sha256, target.archive_sha256) == ("/saved", original_hash, packed_hash)
    target.require_file(saved)
    saved.getMetadata()[GZF_SHA256] = "replaced"
    with pytest.raises(MechaError, match="PROGRAM_CHANGED"):
        target.require_file(saved)


def test_local_file_matching_multiple_programs_requires_a_project_path(backend, tab, tmp_path, monkeypatch):
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"sample")
    digest = gui.file_sha256(binary)

    def copy(path):
        return SimpleNamespace(
            getPathname=lambda: path,
            getFileID=lambda: path,
            getName=lambda: path.split("/")[-1],
            getContentType=lambda: "Program",
            getMetadata=lambda: {"Executable SHA256": digest},
        )

    files = [copy("/b/sample.exe"), copy("/a/sample.exe"), copy("/other.exe")]
    folder = SimpleNamespace(getFiles=lambda: files, getFolders=list)
    data = SimpleNamespace(
        getRootFolder=lambda: folder,
        getFile=lambda path: next((item for item in files if item.getPathname() == path), None),
    )
    monkeypatch.setattr(backend, "_active", lambda: SimpleNamespace(getProjectData=lambda: data))
    monkeypatch.setattr(backend, "new_monitor", lambda timeout: FakeMonitor())
    monkeypatch.setattr(backend, "attach_thread", lambda name: None)
    monkeypatch.setattr(backend, "detach_thread", lambda: None)
    workspace = Workspace(backend, backend.settings, JobRegistry())
    session = ProgramSession(tab[0], backend, backend.settings, workspace)
    workspace.sessions[session.key] = session
    opening = Job("open_program", session.key, owner=None)
    with workspace._lock:
        workspace._leases.begin_open(session.key, opening)
        workspace._leases.complete_open(session.key, opening)
    try:
        for _ in range(2):
            opening = workspace.start_open(OpenSpec(str(binary)))
            assert opening.done.wait(2) and opening.result["status"] == "error"
            error = opening.result["error"]
            assert error["type"] == "AMBIGUOUS_IMPORT"
            assert error["details"] == {"candidates": ["/a/sample.exe", "/b/sample.exe", "/other.exe"]}
            assert workspace.resolve(None) is session
            assert backend.locate(OpenSpec("/b/sample.exe")).key == "/b/sample.exe"
            files.reverse()
    finally:
        workspace.shutdown()


class Tab(FakeProgram):
    """A bound Program that stays alive when closed, and keeps its identity across Save As."""

    def __init__(self):
        super().__init__("a.exe")
        self.file = self.domain_file("/a.exe")
        self.visible = True
        self.changed = True
        self.saves = []
        self.file_listeners = []

    @staticmethod
    def domain_file(path, file_id="original"):
        return SimpleNamespace(
            getPathname=lambda: path,
            getFileID=lambda: file_id,
            equals=lambda other: other.getPathname() == path,
            isReadOnly=lambda: False,
        )

    def addDomainFileListener(self, listener):
        self.file_listeners.append(listener)

    def removeDomainFileListener(self, listener):
        self.file_listeners.remove(listener)

    def save_as(self, domain_file):
        self.file = domain_file
        for listener in self.file_listeners:
            listener.domainFileChanged(self)

    def lock(self, reason):
        with self._lock:
            if self.current is not None:
                return False
            assert not self.locked
            self.locked = True
            return True

    def unlock(self):
        assert self.locked
        self.locked = False

    def getDomainFile(self):
        return self.file

    def isClosed(self):
        return False  # Mecha still holds its consumer while a job is running.

    def canSave(self):
        return True

    def isChanged(self):
        return self.changed

    def saveProgram(self, program):
        assert program is self and self.locked and self.current is None
        self.saves.append(self.file.getPathname())
        self.changed = False


@pytest.fixture
def tab(backend, monkeypatch):
    edt = FakeEdt()
    program = Tab()
    # Ghidra can return different DomainFile objects that compare equal.
    handle = ProgramHandle(key="/a.exe", name="a.exe", program=program, domain_file=Tab.domain_file("/a.exe"))
    backend.project = object()
    monkeypatch.setattr(gui, "_file_listener", lambda fn: SimpleNamespace(domainFileChanged=fn))
    backend._register(handle, handle.domain_file.getFileID())
    backend.boundary = WriteBoundary(idle_timeout=1.0, edt=edt)
    backend._local.monitor = FakeMonitor()
    monkeypatch.setattr(backend, "project_is_open", lambda: True)
    monkeypatch.setattr(gui, "tool_showing", lambda project, p: p if p.visible else None)
    monkeypatch.setattr(gui, "_manager", lambda tool: tool)
    monkeypatch.setattr(gui, "post_to_edt", lambda fn, **kwargs: edt.run(fn))
    monkeypatch.setattr(gui, "run_on_edt", edt.run)
    monkeypatch.setattr(swing, "is_edt", edt.is_edt)
    try:
        yield handle, edt
    finally:
        edt.close()


@pytest.mark.parametrize("changed", ["file_id", "sha256", "program"])
def test_local_file_match_is_checked_again_before_binding(backend, tab, tmp_path, monkeypatch, changed):
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"sample")
    digest = gui.file_sha256(binary)
    current = {"file_id": "original", "sha256": digest}
    source = Tab.domain_file("/a.exe")
    source.getFileID = lambda: current["file_id"]
    source.getContentType = lambda: "Program"
    source.getMetadata = lambda: {"Executable SHA256": current["sha256"]}
    source.getName = lambda: "a.exe"

    def candidates():
        yield source
        # While checking for duplicates, a different file takes the same path.
        # Even the old DomainFile now answers with the new file's ID.
        current[changed] = "replacement"

    folder = SimpleNamespace(getFiles=candidates, getFolders=list)
    data = SimpleNamespace(getRootFolder=lambda: folder, getFile=lambda key: source if key == "/a.exe" else None)
    monkeypatch.setattr(backend, "_active", lambda: SimpleNamespace(getProjectData=lambda: data))
    monkeypatch.setitem(sys.modules, "java.lang", SimpleNamespace(Object=object))
    program = Tab()
    program.file = source
    program.getExecutableSHA256 = lambda: current.get("program", digest)
    consumers, opens = [], []
    program.addConsumer = lambda consumer: consumers.append(consumer) or True

    def open_tab(*args, **kwargs):
        opens.append(source)
        return program

    monkeypatch.setattr(gui, "open_in_gui", open_tab)
    with pytest.raises(MechaError, match="PROGRAM_CHANGED"):
        backend.open_program(OpenSpec(str(binary)), FakeMonitor(), lambda _: None)
    assert len(opens) == int(changed == "program")
    assert not consumers and not program.file_listeners


def test_backend_writes_go_through_the_boundary_on_the_swing_thread(backend, tab):
    handle, _ = tab
    result, outcome = backend.transact(
        handle, "Mecha: rename", lambda: (handle.program.touch(), threading.current_thread().name)[1]
    )
    assert result == "fake-edt" and outcome.committed and outcome.changed
    assert backend.undo(handle, 1) == ["rename"]


def test_waiting_save_respects_dont_save_on_a_closing_tab(backend, tab):
    handle, _ = tab
    program = handle.program
    program.locked = True

    def discard(_seconds):
        program.visible = False
        program.locked = False

    backend.boundary._sleep = discard
    with pytest.raises(MechaError) as raised:
        backend.save(handle, None)
    assert raised.value.code == "PROGRAM_NOT_OPEN"
    assert not program.saves and not backend.is_open(handle)


def test_last_tab_close_retires_the_consumer_and_reaps_the_worker_after_use(backend, tab, monkeypatch):
    handle, edt = tab
    program = handle.program
    released = []
    program.release = lambda consumer: released.append(consumer)
    first = object()
    other = SimpleNamespace(isVisible=lambda p: p is program)
    tools = [first, other]
    monkeypatch.setattr(gui.readiness, "running_program_tools", lambda project: tools)
    monkeypatch.setattr(backend, "attach_thread", lambda name: None)
    monkeypatch.setattr(backend, "detach_thread", lambda: None)
    workspace = Workspace(backend, backend.settings, JobRegistry())
    session = ProgramSession(handle, backend, backend.settings, workspace)
    workspace.sessions[session.key] = session
    opening = Job("open_program", session.key, owner="viewer")
    with workspace._lock:
        workspace._leases.begin_open(session.key, opening)
        workspace._leases.complete_open(session.key, opening)
    session.namespaces["viewer"] = {"saved": 42}
    disposed = threading.Event()
    monkeypatch.setattr(session.db, "dispose", disposed.set)
    try:
        edt.run(lambda: backend._tab_closed(first, program))
        assert backend.is_open(handle) and not released
        tools.remove(first)
        with session._busy:  # still borrowed by another running call
            edt.run(lambda: backend._tab_closed(other, program))
            assert released == [handle.consumer] and not backend.is_open(handle)
            backend._reap_tabs()
            assert not workspace.sessions and not workspace.visible_keys("viewer")
            assert not disposed.is_set() and session.namespaces["viewer"]["saved"] == 42
        session._thread.join(2)
        assert disposed.is_set() and not session.namespaces and not session._thread.is_alive()
        assert not backend._bindings and released == [handle.consumer]
    finally:
        workspace._forget(session)


def test_swing_can_read_another_program_and_cancel_while_its_card_is_slow(monkeypatch):
    from tests.unit.test_gui_session import GuiLikeBackend, start

    edt = FakeEdt()
    backend = GuiLikeBackend(edt)
    workspace = Workspace(backend, Settings(), JobRegistry())
    started, resume, ready = threading.Event(), threading.Event(), threading.Event()
    listing = threading.Thread(target=workspace.list)
    describe = backend.describe

    def slow_card(handle, *, summary=False):
        if handle.key == "/b.exe":
            started.set()
            assert resume.wait(5)
        return describe(handle, summary=summary)

    try:
        for path in ("/a.exe", "/b.exe"):
            opening = workspace.start_open(OpenSpec(path))
            assert opening.done.wait(2) and opening.result["status"] == "ok"
        a = workspace.resolve("/a.exe")
        a.namespace["started_on_swing"] = threading.Event()
        monkeypatch.setattr(backend, "describe", slow_card)
        listing.start()
        assert started.wait(2)
        job = start(
            a,
            """
def action():
    started_on_swing.set()
    assert programs["/b.exe"] is not None
    while True:
        pass
db.write("lookup", action)
""",
            timeout=0.25,
        )
        assert a.namespace["started_on_swing"].wait(1)
        caller = threading.Thread(target=edt.run, args=(ready.set,))
        caller.start()
        assert ready.wait(1)
        assert job.done.wait(1) and job.result["status"] == "timeout"
        caller.join(2)
    finally:
        resume.set()
        if listing.ident is not None:
            listing.join(2)
        workspace.shutdown()
        edt.close()


@pytest.mark.parametrize("event", ["cancelled", "save_as", "time_limit"])
def test_pending_navigation_cannot_run_against_a_stale_tab_or_call(backend, tab, monkeypatch, event):
    handle, edt = tab
    program = handle.program
    program.getMemory = lambda: SimpleNamespace(contains=lambda address: True)
    program.getListing = lambda: SimpleNamespace(getCodeUnitContaining=lambda address: None)
    monitor = backend._local.monitor
    posted = []
    selected = []
    monkeypatch.setattr(gui_context, "_manager", lambda tool: selected.append(tool))

    def post(fn, **_kwargs):
        posted.append(fn)
        if event == "time_limit":
            return
        if event == "save_as":
            program.file = Tab.domain_file("/b.exe")
        else:
            monitor.cancel()
        edt.run(fn)

    monkeypatch.setattr(gui_context, "post_to_edt", post)
    monkeypatch.setattr(gui_context, "SHOW_CONFIRM_SECONDS", 0.1)
    session = SimpleNamespace(program=program, handle=handle, monitor=monitor)
    with pytest.raises((ExecutionInterrupted, MechaError)) as raised:
        backend.gui_show(session, 123)
    if event == "time_limit":
        assert raised.value.code == "GUI_BUSY"
        edt.run(posted.pop())
    elif event == "save_as":
        assert raised.value.code == "PROGRAM_NOT_OPEN"
    else:
        assert raised.value.reason == "cancelled"
    assert not selected and not edt.escaped


def test_save_as_expires_a_visible_binding_permanently(backend, tab):
    handle, _ = tab
    assert backend.is_open(handle)
    handle.program.file = Tab.domain_file("/b.exe")
    assert not backend.is_open(handle)
    handle.program.file = handle.domain_file
    assert not backend.is_open(handle), "an expired binding cannot become valid again"


def test_a_file_change_expires_the_binding_immediately_and_releases_the_listener(backend, tab):
    handle, _ = tab
    program = handle.program
    assert len(program.file_listeners) == 1
    program.save_as(Tab.domain_file("/b.exe", "different"))
    program.save_as(handle.domain_file)
    assert backend._binding(handle).expired and backend._tabs_changed.is_set()
    backend._reap_tabs()
    assert not program.file_listeners and backend._binding(handle) is None


def test_releasing_a_binding_removes_its_file_listener_only(backend, tab):
    handle, _ = tab
    backend.close(handle, save=False)
    assert not handle.program.file_listeners
    handle.program.save_as(Tab.domain_file("/b.exe"))
    assert not backend._tabs_changed.is_set()


@pytest.mark.parametrize("reaper", [False, True])
def test_unbinding_keeps_the_consumer_visible_until_swing_releases_it(backend, tab, monkeypatch, reaper):
    handle, edt = tab
    program = handle.program
    released = []
    before_reopen = []
    program.release = lambda consumer: released.append((consumer, edt.is_edt()))
    monkeypatch.setattr(gui.readiness, "running_program_tools", lambda project: [program])

    def close_and_reopen():
        # The last tab goes away in the turn just before the worker's queued release.
        program.visible = False
        backend._tab_closed(program, program)
        before_reopen.extend(released)
        program.visible = True

    edt.before_run = close_and_reopen
    if reaper:
        program.save_as(Tab.domain_file("/b.exe", "different"))
        backend._reap_tabs()
    else:
        backend.close(handle, save=False)
    assert before_reopen == released == [(handle.consumer, True)]
    assert backend._binding(handle) is None and not program.file_listeners


def test_interrupted_release_is_retried_on_swing_even_without_a_session(backend, tab, monkeypatch):
    handle, edt = tab
    released = []
    handle.program.release = lambda consumer: released.append(edt.is_edt())

    def interrupted(callback):
        raise MechaError(swing.GUI_BUSY, "interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(gui, "run_on_edt", interrupted)
        backend.close(handle, save=False)
    assert backend._binding(handle).expired and not released
    backend._reap_tabs()
    assert released == [True] and backend._binding(handle) is None


def test_queued_release_does_not_touch_ghidra_after_jvm_exit_begins(backend, tab):
    handle, edt = tab
    released = []
    handle.program.release = released.append
    edt.before_run = backend.launch.exiting.set
    backend.close(handle, save=False)
    assert not released and handle.program.file_listeners


@pytest.mark.parametrize("stage", ["starting", "queued", "hidden"])
def test_cancelled_open_does_not_open_a_tab_or_present_an_open_prompt(tab, monkeypatch, stage):
    handle, edt = tab
    program = handle.program
    monitor = FakeMonitor()
    opened = []
    hidden = stage == "hidden"
    manager = SimpleNamespace(
        isVisible=lambda p: False,
        getAllOpenPrograms=lambda: [program] if hidden else [],
        openProgram=lambda *args: opened.append(args),
    )

    def ensure_browser(project):
        if stage == "starting":
            monitor.cancel()
        return manager

    services = SimpleNamespace(ProgramManager=SimpleNamespace(OPEN_VISIBLE=1))
    model = SimpleNamespace(DomainFile=SimpleNamespace(DEFAULT_VERSION=-1))
    monkeypatch.setitem(sys.modules, "ghidra.app.services", services)
    monkeypatch.setitem(sys.modules, "ghidra.framework.model", model)
    monkeypatch.setattr(gui.readiness, "running_program_tools", lambda project: [manager])
    monkeypatch.setattr(gui.readiness, "ensure_code_browser", ensure_browser)
    if stage != "starting":
        edt.before_run = monitor.cancel
    with pytest.raises(ExecutionInterrupted):
        gui.open_in_gui(object(), handle.domain_file, monitor)
    assert not opened and not edt.escaped


@pytest.mark.parametrize("event", ["save_as", "replacement", "unchanged"])
def test_queued_open_rechecks_the_hidden_program_before_showing_it(tab, monkeypatch, event):
    handle, edt = tab
    program = handle.program
    program.visible = False
    opened = []

    def show(p, state):
        opened.append(p.getDomainFile().getPathname())
        p.visible = True

    manager = SimpleNamespace(
        isVisible=lambda p: p.visible,
        getAllOpenPrograms=lambda: [program],
        openProgram=show,
    )
    services = SimpleNamespace(ProgramManager=SimpleNamespace(OPEN_VISIBLE=1))
    model = SimpleNamespace(DomainFile=SimpleNamespace(DEFAULT_VERSION=-1))
    monkeypatch.setitem(sys.modules, "ghidra.app.services", services)
    monkeypatch.setitem(sys.modules, "ghidra.framework.model", model)
    monkeypatch.setattr(gui.readiness, "running_program_tools", lambda project: [manager])

    def change_file():
        if event == "save_as":
            program.save_as(Tab.domain_file("/b.exe"))
        elif event == "replacement":
            program.save_as(Tab.domain_file("/a.exe", "replacement"))
            handle.domain_file.getFileID = program.file.getFileID

    edt.before_run = change_file
    if event == "unchanged":
        assert gui.open_in_gui(object(), handle.domain_file, FakeMonitor()) is program
        assert opened == ["/a.exe"]
    else:
        with pytest.raises(MechaError):
            gui.open_in_gui(object(), handle.domain_file, FakeMonitor())
        assert not opened
    assert not edt.escaped


@pytest.mark.parametrize("outcome", ["stale", "cancelled", "dismissed", "correct", "replaced", "replaced_on_flush"])
def test_open_during_save_as_only_retries_a_stale_locator(outcome):
    old, moved = Tab(), Tab()
    moved.file = Tab.domain_file("/saved-as.exe")
    monitor = FakeMonitor()
    events = []
    file_id = old.file.getFileID()
    if outcome == "replaced":
        old.file.getFileID = lambda: "replacement"

    def flush():
        events.append("flush")
        if outcome == "cancelled":
            monitor.cancel()
        if outcome == "replaced_on_flush":
            old.file.getFileID = lambda: "replacement"

    def open_file(file, version, state):
        assert file is old.file
        events.append("open")
        if outcome == "dismissed":
            return None
        if outcome == "correct" or "flush" in events:
            return old
        return moved

    moved.flushEvents = flush
    manager = SimpleNamespace(getAllOpenPrograms=lambda: [moved], openProgram=open_file)
    gui._open_file_tab(manager, old.file, -1, 1, monitor, file_id)
    expected = {
        "stale": ["open", "flush", "open"],
        "cancelled": ["open", "flush"],
        "replaced": [],
        "replaced_on_flush": ["open", "flush"],
    }
    assert events == expected.get(outcome, ["open"])


def test_save_in_gui_also_rechecks_the_file_without_a_session(backend, tab):
    handle, edt = tab
    edt.before_run = lambda: setattr(handle.program, "file", Tab.domain_file("/b.exe"))
    with pytest.raises(MechaError) as raised:
        gui.save_in_gui(backend.project, handle.program, backend.boundary)
    assert raised.value.code == "PROGRAM_NOT_OPEN" and not handle.program.saves


@pytest.mark.parametrize("operation", ["save", "undo", "write"])
@pytest.mark.parametrize("event", ["closed", "save_as", "round_trip", "replaced", "project_closed", "cancelled"])
def test_queued_changes_require_the_original_tab_and_a_live_call(backend, tab, monkeypatch, operation, event):
    handle, edt = tab
    program = handle.program
    program.undo_names = ["Mecha: edit"]
    assert backend.is_open(handle)
    monitor = backend._local.monitor

    def before_run():
        if event == "closed":
            program.visible = False
        elif event == "save_as":
            program.file = Tab.domain_file("/b.exe")
        elif event == "round_trip":
            # The program can even revert to the first file ID before the next poll.
            program.save_as(Tab.domain_file("/b.exe", "different"))
            program.save_as(Tab.domain_file("/a.exe"))
        elif event == "replaced":
            # No notification. GhidraFile.getFileID now resolves to the new ID
            # even on the old file object. Only an immutable snapshot detects it.
            program.file = Tab.domain_file("/a.exe", "replacement")
            handle.domain_file.getFileID = program.file.getFileID
        elif event == "project_closed":
            monkeypatch.setattr(backend, "project_is_open", lambda: False)
        else:
            monitor.cancel()

    edt.before_run = before_run
    with pytest.raises((ExecutionInterrupted, MechaError)) as raised:
        if operation == "save":
            backend.save(handle, monitor)
        elif operation == "undo":
            backend.undo(handle, 1)
        else:
            backend.transact(handle, "Mecha: edit", program.touch)
    if event == "cancelled":
        assert raised.value.reason == "cancelled"
    else:
        assert raised.value.code == ("PROJECT_CLOSED" if event == "project_closed" else "PROGRAM_NOT_OPEN")
    assert not program.saves and not program.threads and program.undo_names == ["Mecha: edit"]


@pytest.mark.parametrize("operation", ["undo", "write"])
def test_save_as_after_validation_prevents_transaction_start_and_undo(backend, tab, monkeypatch, operation):
    handle, edt = tab
    program = handle.program
    program.undo_names = ["Mecha: edit"]
    guard = edt.transaction_guard

    def after_validation(target):
        # A Save As can finish after the visibility and file-ID checks. A second
        # switch can even make the path and ID match again before the lock is held.
        program.save_as(Tab.domain_file("/b.exe", "different"))
        program.save_as(handle.domain_file)
        return guard(target)

    monkeypatch.setattr(edt, "transaction_guard", after_validation)
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        if operation == "undo":
            backend.undo(handle, 1)
        else:
            backend.transact(handle, "Mecha: stale", program.touch)
    assert not program.threads and program.undo_names == ["Mecha: edit"]


def test_save_uses_the_domain_object_interface_when_get_lock_shadows_lock(backend, tab, monkeypatch):
    handle, edt = tab
    program = handle.program
    interface = object()
    as_domain_object = SimpleNamespace(lock=program.lock)

    def cast(target, kind):
        assert target is program and kind is interface
        return as_domain_object

    monkeypatch.setitem(sys.modules, "jpype", SimpleNamespace(JObject=cast))
    monkeypatch.setitem(sys.modules, "ghidra.framework.model", SimpleNamespace(DomainObject=interface))
    monkeypatch.setattr(edt, "lock_for_save", _SwingEdt.lock_for_save)
    monkeypatch.setattr(program, "lock", object())
    backend.save(handle, None)
    assert program.saves == [handle.key] and not program.locked


def test_save_reserves_the_program_without_blocking_the_save_worker(backend, tab, monkeypatch):
    handle, _ = tab
    program = handle.program
    entered, inspected = threading.Event(), threading.Event()
    observed = []
    lock = program.lock

    def background_command():
        entered.set()
        with program._lock:
            observed.append(program.isLocked())
            inspected.set()

    worker = threading.Thread(target=background_command)

    def reserve(reason):
        worker.start()
        assert entered.wait(2)
        assert not inspected.wait(0.05), "the idle check and lock must share the manager monitor"
        return lock(reason)

    def save(target):
        assert inspected.wait(2), "Ghidra's save task needs the transaction manager"
        Tab.saveProgram(program, target)

    monkeypatch.setattr(program, "lock", reserve)
    monkeypatch.setattr(program, "saveProgram", save)
    backend.save(handle, None)
    worker.join(2)
    assert observed == [True] and program.saves == [handle.key] and not program.locked


@pytest.mark.parametrize("event", ["cancel", "replacement"])
def test_save_rechecks_the_request_after_locking_the_program(backend, tab, monkeypatch, event):
    handle, _ = tab
    program = handle.program
    monitor = backend._local.monitor
    lock = program.lock

    def reserve(reason):
        assert lock(reason)
        if event == "cancel":
            monitor.cancel()
        else:
            program.file = Tab.domain_file(handle.key, "replacement")
        return True

    monkeypatch.setattr(program, "lock", reserve)
    with pytest.raises(ExecutionInterrupted if event == "cancel" else MechaError):
        backend.save(handle, monitor)
    assert not program.locked and not program.saves and program.changed


def test_cancelled_save_abandons_the_request_before_swing_takes_it(backend, tab, monkeypatch):
    handle, edt = tab
    posted = []
    monitor = backend._local.monitor

    def enqueue(fn, **_kwargs):
        posted.append(fn)
        monitor.cancel()

    monkeypatch.setattr(gui, "post_to_edt", enqueue)
    with pytest.raises(ExecutionInterrupted):
        backend.save(handle, monitor)
    edt.run(posted.pop())
    assert handle.program.saves == []


def test_save_already_started_is_observed_past_the_admission_deadline(backend, tab, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    handle, edt = tab
    started, release = threading.Event(), threading.Event()
    now = 0.0

    def slow_save(program):
        started.set()
        assert release.wait(3)
        Tab.saveProgram(program, program)

    def post(fn, **kwargs):
        nonlocal now
        pool.submit(edt.run, fn)
        assert started.wait(2)
        now = 2.0

    monkeypatch.setattr(handle.program, "saveProgram", slow_save)
    monkeypatch.setattr(gui, "post_to_edt", post)
    monkeypatch.setattr(gui, "time", SimpleNamespace(monotonic=lambda: now, sleep=lambda _: release.set()))
    with ThreadPoolExecutor() as pool:
        try:
            gui.save_in_gui(backend.project, handle.program, backend.boundary, timeout=1)
            assert handle.program.saves == ["/a.exe"]
        finally:
            release.set()


def test_borrowed_tab_observes_job_cancellation_before_the_monitor_is_notified(backend, tab):
    handle, edt = tab
    job = JobRegistry().create("execute", "/other.exe")
    backend._binding(handle).session = SimpleNamespace(_borrower=SimpleNamespace(current_job=job, cancel_reason=None))
    handle.program.undo_names = ["Mecha: edit"]
    edt.before_run = job.cancel
    with pytest.raises(ExecutionInterrupted):
        backend.undo(handle, 1)
    assert handle.program.undo_names == ["Mecha: edit"] and not backend._local.monitor.isCancelled()


@pytest.mark.parametrize("success", [True, False])
def test_save_already_in_progress_reports_its_outcome_even_after_cancel(backend, tab, monkeypatch, success):
    handle, edt = tab
    monitor = backend._local.monitor

    def save(program):
        monitor.cancel()
        if success:
            Tab.saveProgram(program, program)

    def save_then_edit(fn, **_kwargs):
        edt.run(fn)
        handle.program.changed = True  # a new GUI edit after the save cannot change its outcome

    monkeypatch.setattr(gui, "post_to_edt", save_then_edit)
    monkeypatch.setattr(handle.program, "saveProgram", save)
    if success:
        backend.save(handle, monitor)
        assert handle.program.saves == ["/a.exe"]
    else:
        with pytest.raises(MechaError) as raised:
            backend.save(handle, monitor)
        assert raised.value.code == "SAVE_FAILED"
        assert not handle.program.saves
    assert not handle.program.locked


def test_cancellation_during_undo_reports_only_the_steps_already_taken(backend, tab, monkeypatch):
    handle, _ = tab
    monitor = backend._local.monitor
    handle.program.undo_names = ["Mecha: first", "Mecha: last"]

    def undo():
        FakeProgram.undo(handle.program)
        monitor.cancel()

    monkeypatch.setattr(handle.program, "undo", undo)
    assert backend.undo(handle, 2) == ["last"]
    assert handle.program.undo_names == ["Mecha: first"]


def test_a_program_closed_behind_the_servers_back_is_bound_anew():
    """The user closed the tab: the next open_program must open it again, not hand out the dead session."""
    fake = FakeBackend(capabilities=GUI)
    workspace = Workspace(fake, Settings(default_timeout=10.0), JobRegistry())
    try:
        first = workspace.start_open(OpenSpec(path="/bin/sample.exe"))
        assert first.done.wait(10) and first.result["status"] == "ok"
        stale = workspace.resolve(None)
        stale.handle.program.closed = True  # what GuiBackend.is_open reports once the tab is gone
        with pytest.raises(MechaError) as raised:
            workspace.resolve(None)
        assert raised.value.code == "PROGRAM_NOT_OPEN"

        workspace.sessions[stale.key] = stale  # the same, noticed first by open_program instead of a call
        stale.closed = False
        again = workspace.start_open(OpenSpec(path="/bin/sample.exe"))
        assert again.done.wait(10) and again.result["status"] == "ok", again.result
        assert "already_open" not in again.result
        assert workspace.resolve(None) is not stale
    finally:
        workspace.shutdown()


# --------------------------------------------------------------------------- the API and its documentation


def test_gui_api_is_documented_and_small():
    members = public_members(Gui)
    assert [name for name, _kind, _value in members] == ["context", "show"]
    for name, _kind, value in members:
        doc = inspect.getdoc(value)
        assert doc and "\n" not in doc, f"Gui.{name} needs a one-line docstring"
        assert f"Gui.{name}" in NOTES


def test_digest_and_tools_name_the_gui_api_only_in_the_gui_backend():
    with_gui = build_digest({"write": True, "gui": True})
    assert "class Gui:  # db.gui" in with_gui
    assert "def context(self) -> dict" in with_gui and "def show(self, ref: Ref) -> dict" in with_gui
    assert "The user sees every write at once" in with_gui
    assert "class Gui" not in build_digest({"write": True})
    gui_tools = {tool.name: tool for tool in build_tools(Settings(backend="gui"), GUI_CAPABILITIES)}
    assert "class Gui" in gui_tools["execute"].tool.description
    assert "class Gui" not in {tool.name: tool for tool in build_tools(Settings(), GUI)}["execute"].tool.description


def test_search_serves_the_gui_recipes_only_with_the_gui_feature():
    recipes = {name: split_recipe(source) for name, source in recipe_sources().items() if name.startswith("gui_")}
    assert sorted(recipes) == ["gui_current_location", "gui_show"]
    for _title, notes, code in recipes.values():
        assert recipe_requirements(notes) == {"gui"}
        assert "db.gui." in code
    assert 'context["is_session_program"]' in recipes["gui_current_location"][2]

    with_gui = SearchIndex({"write": True, "gui": True})
    assert "db.gui.context" in with_gui.search("recipe:gui_current_location")["detail"]["text"]
    assert "db.gui.show" in with_gui.search("recipe:gui_show")["detail"]["text"]
    assert with_gui.search("db.gui.show")["detail"]["kind"] == "api"
    names = [hit["name"] for hit in with_gui.search("what is the user looking at in Ghidra", limit=8)["results"]]
    assert "db.gui.context" in names or "recipe:gui_current_location" in names

    plain = SearchIndex({"write": True})
    for query in ("recipe:gui_show", "db.gui.context", "go to address in the user's listing"):
        found = plain.search(query)
        names = [hit["name"] for hit in found["results"]] + [found.get("detail", {}).get("name", "")]
        assert not any(name.startswith(("recipe:gui", "db.gui.")) for name in names), names


class _Session:
    """What ``Gui`` needs of a session."""

    def __init__(self):
        self.program = object()
        self.calls: list[tuple] = []
        self.backend = self
        self.cancelled = False

    def check_cancelled(self):
        if self.cancelled:
            raise MechaError("CANCELLED", "cancelled")

    def gui_context(self, session):
        self.calls.append(("context", session))
        return {"tool": "CodeBrowser"}

    def gui_show(self, session, address):
        self.calls.append(("show", session, address))
        return {"shown": True}


def test_gui_api_delegates_to_the_backend(monkeypatch):
    session = _Session()
    gui = Gui(session)
    assert gui.context() == {"tool": "CodeBrowser"}
    monkeypatch.setattr("mecha_ghidra.api.gui.to_address", lambda program, ref: ("address-of", program, ref))
    assert gui.show("main") == {"shown": True}
    assert session.calls == [("context", session), ("show", session, ("address-of", session.program, "main"))]
    assert "show(ref)" in repr(gui)
    session.cancelled = True
    with pytest.raises(MechaError):
        gui.show("main")
