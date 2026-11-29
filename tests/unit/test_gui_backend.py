"""The GUI backend without a JVM: command-line routing, what the backend refuses, the API it adds."""

from __future__ import annotations

import inspect
import sys
import threading
import time

import pytest

from mecha_ghidra import cli
from mecha_ghidra.api.gui import Gui
from mecha_ghidra.config import Settings
from mecha_ghidra.docs.digest import NOTES, build_digest, public_members
from mecha_ghidra.docs.index import SearchIndex, recipe_requirements, recipe_sources, split_recipe
from mecha_ghidra.errors import MechaError
from mecha_ghidra.gui import relay as relay_module
from mecha_ghidra.gui import runtime as runtime_module
from mecha_ghidra.gui.backend import GUI_CAPABILITIES, GuiBackend
from mecha_ghidra.gui.readiness import native_project_location
from mecha_ghidra.gui.registry import ProjectRegistry
from mecha_ghidra.gui.write import WriteBoundary
from mecha_ghidra.runtime.backend import Backend, OpenSpec, ProgramHandle
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from mecha_ghidra.server.tools import build_tools
from tests.fakes import FakeBackend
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


def test_backend_writes_go_through_the_boundary_on_the_swing_thread(backend):
    edt = FakeEdt()
    try:
        backend.boundary = WriteBoundary(idle_timeout=1.0, edt=edt)
        program = FakeProgram()
        handle = ProgramHandle(key="/a.exe", name="a.exe", program=program)
        result, outcome = backend.transact(
            handle, "Mecha: rename", lambda: (program.touch(), threading.current_thread().name)[1]
        )
        assert result == "fake-edt" and outcome.committed and outcome.changed
        assert backend.undo(handle, 1) == ["rename"]
    finally:
        edt.close()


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
