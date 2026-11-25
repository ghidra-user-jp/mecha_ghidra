"""db.shared against a real Ghidra Server, started for the run from the installation's own jars.

Opt-in on top of the runtime tests: ``GHIDRA_SHARED_SERVER_VALIDATION=1``.  The
server runs in the foreground from a temp directory (repositories, user file,
log), without a keystore, which makes it bind to 127.0.0.1 only; nothing is
installed and the Ghidra installation is not written to.  Two local project
caches of one repository ("alice" and "bob") stand in for two users.
"""

from __future__ import annotations

import hashlib
import os
import random
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from mecha_ghidra.config import Settings, SharedProjectSettings
from mecha_ghidra.docs.index import recipe_sources, split_recipe
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.headless import preserved_project_preferences
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.session import Workspace
from tests.conftest import FIXTURE

pytestmark = pytest.mark.skipif(
    os.environ.get("GHIDRA_SHARED_SERVER_VALIDATION") != "1",
    reason="Ghidra Server tests: set GHIDRA_SHARED_SERVER_VALIDATION=1 (starts a server on loopback)",
)

USER, PASSWORD = "mecha", "throwaway-test-password"
REPOSITORY = "mecha_tests"
# Ghidra 12.2 clients authenticate the server's certificate; this server has a self-signed one.
LOOPBACK_WAIVER = "ghidra.disable.loopback.server.authentication"
HERE = "db.info.min_address"


def free_base_port() -> int:
    """A port whose two successors are free as well: the server takes three."""
    for _attempt in range(100):
        base = random.randrange(20000, 40000)
        sockets = []
        try:
            for offset in range(3):
                probe = socket.socket()
                sockets.append(probe)
                probe.bind(("127.0.0.1", base + offset))
            return base
        except OSError:
            continue
        finally:
            for probe in sockets:
                probe.close()
    raise RuntimeError("no three free loopback ports in a row")


def server_command(install: Path, root: Path, port: int) -> list[str]:
    fragment = install / "Ghidra" / "Features" / "GhidraServer" / "data" / "classpath.frag"
    jars = [
        str(install / line.split("${ghidra_home}/", 1)[1].strip())
        for line in fragment.read_text().splitlines()
        if "${ghidra_home}/" in line
    ]
    java = Path(os.environ["JAVA_HOME"]) / "bin" / "java"
    return [
        str(java),
        "-Xmx512M",
        "-Djava.net.preferIPv4Stack=true",
        f"-Djava.io.tmpdir={root / 'tmp'}",
        "-Dghidra.tls.server.protocols=TLSv1.2;TLSv1.3",
        "-cp",
        os.pathsep.join(jars),
        "ghidra.server.remote.GhidraServer",
        "-a0",  # local passwords
        "-u",  # the client names its user
        "-e0",  # passwords do not expire
        f"-p{port}",
        str(root / "repositories"),
    ]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """A Ghidra Server on loopback with one user; stopped and deleted with the temp directory."""
    install = Path(os.environ["GHIDRA_INSTALL_DIR"])
    root = tmp_path_factory.mktemp("ghidra_server")
    (root / "tmp").mkdir()
    (root / "repositories").mkdir()
    salt = "Mg26"
    digest = hashlib.sha256((salt + PASSWORD).encode()).hexdigest()
    (root / "repositories" / "users").write_text(f"{USER}:{salt}{digest}:*\n")  # the format svrAdmin writes
    port = free_base_port()
    environment = {key: value for key, value in os.environ.items() if key != "JAVA_TOOL_OPTIONS"}
    with open(root / "console.log", "wb") as console:
        process = subprocess.Popen(
            server_command(install, root, port), cwd=root, stdout=console, stderr=subprocess.STDOUT, env=environment
        )

    def stop() -> None:
        process.terminate()
        try:
            process.wait(15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(15)

    try:
        deadline = time.monotonic() + 90
        while True:
            assert process.poll() is None, (root / "console.log").read_text()[-3000:]
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert time.monotonic() < deadline, "the Ghidra Server did not start listening"
                time.sleep(0.5)
        yield SimpleNamespace(port=port, root=root, stop=stop)
    finally:
        stop()


@pytest.fixture(scope="module")
def caches(server, tmp_path_factory):
    """Two shared projects on the one repository, each opened the way the CLI opens a project."""
    from mecha_ghidra.runtime import jvm
    from mecha_ghidra.runtime.headless import HeadlessBackend

    jvm.start_headless_jvm(None)
    from ghidra.framework.client import ClientUtil, HeadlessClientAuthenticator, PasswordClientAuthenticator
    from ghidra.framework.model import ProjectLocator
    from ghidra.net import DefaultSSLContextInitializer
    from ghidra.pyghidra import PyGhidraProjectManager
    from java.lang import System

    System.setProperty(LOOPBACK_WAIVER, "true")
    DefaultSSLContextInitializer.initialize(True)
    previous = ClientUtil.getClientAuthenticator()
    projects = tmp_path_factory.mktemp("shared_projects")
    samples = tmp_path_factory.mktemp("shared_samples")
    backends, workspaces = [], {}
    try:
        # Administration, as the user would do it in Ghidra: a repository and two project caches of it.
        ClientUtil.setClientAuthenticator(PasswordClientAuthenticator(USER, PASSWORD))
        adapter = None
        for _attempt in range(20):  # the registry port opens a moment before the server is registered
            adapter = ClientUtil.getRepositoryServer("localhost", server.port, True)
            if adapter.isConnected():
                break
            time.sleep(0.5)
        assert adapter is not None and adapter.isConnected(), "could not log in to the test server"
        adapter.createRepository(REPOSITORY)
        for name in ("alice", "bob"):
            repository = adapter.getRepository(REPOSITORY)
            repository.connect()
            with preserved_project_preferences():  # creating a project must not touch the user's GUI preferences
                PyGhidraProjectManager().createProject(ProjectLocator(str(projects), name), repository, False).close()
        # Forget that login: from here on only what HeadlessBackend installs from the settings may connect.
        ClientUtil.clearRepositoryAdapter("localhost", server.port)
        HeadlessClientAuthenticator.installHeadlessClientAuthenticator(None, None, False)

        credentials = SharedProjectSettings(user=USER, password=PASSWORD)
        for name in ("alice", "bob"):
            settings = Settings(project_location=projects, project_name=name, shared=credentials, default_timeout=120.0)
            backend = HeadlessBackend(settings)
            backend.start()
            backends.append(backend)
            workspaces[name] = Workspace(backend, settings, JobRegistry())
        yield SimpleNamespace(samples=samples, server=server, **workspaces)
    finally:
        for workspace in workspaces.values():
            workspace.shutdown()
        for backend in backends:
            backend.shutdown()
        ClientUtil.clearRepositoryAdapter("localhost", server.port)
        ClientUtil.setClientAuthenticator(previous)
        System.clearProperty(LOOPBACK_WAIVER)
        DefaultSSLContextInitializer.initialize(True)


def open_in(workspace: Workspace, path: str) -> dict:
    job = workspace.start_open(OpenSpec(path=path, analyze=False))
    assert job.done.wait(300), "open did not finish"
    assert job.result["status"] == "ok", job.result
    return job.result


def run_in(workspace: Workspace, program: str, code: str, timeout: float = 120.0) -> dict:
    session = workspace.resolve(program)
    job = workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute(code, timeout=timeout, max_output_chars=200_000), wait=30)
    assert job.done.wait(timeout + 60), "snippet did not finish"
    return job.result


@pytest.fixture
def program(caches, request):
    """A private file of its own for this test in alice's cache."""
    name = request.node.name.removeprefix("test_")[:40] + ".exe"
    # Trailing bytes change the hash only: a file with a known hash would open the program imported earlier.
    (caches.samples / name).write_bytes(FIXTURE.read_bytes() + name.encode())
    card = open_in(caches.alice, str(caches.samples / name))
    assert card["imported"] is True and "shared" not in card
    return "/" + name


def user_of(workspace: Workspace, program: str, *, lazy: bool = False):
    """``user(code)`` returns the result of a snippet that must succeed; ``user.run(code)`` the whole envelope."""

    def run(code: str) -> dict:
        if lazy and program not in workspace.sessions:
            # A file added from another project arrives as a server event; ask instead of waiting for it.
            workspace.backend.project.getProjectData().refresh(True)
            open_in(workspace, program)
        return run_in(workspace, program, code)

    def value(code: str) -> object:
        result = run(code)
        assert result["status"] == "ok", result.get("error")
        return result["result"]

    value.run = run
    return value


@pytest.fixture
def alice(caches, program):
    return user_of(caches.alice, program)


@pytest.fixture
def bob(caches, program):
    """The same program seen from the second cache; opened on first use, after alice has shared it."""
    return user_of(caches.bob, program, lazy=True)


def comment(text: str) -> str:
    return f"db.set_comment({HERE}, {text!r}, kind='plate')"


def test_the_backend_logs_in_with_the_configured_credentials(caches, alice):
    listing = caches.alice.list()
    assert listing["shared_project"] == {
        "configured": True,
        "connected": True,
        "server": f"localhost:{caches.server.port}",
        "repository": REPOSITORY,
        "user": USER,
    }
    status = alice("db.shared.status()")
    assert status["versioned"] is False and status["can_add"] is True and status["connected"] is True
    assert status["repository"] == REPOSITORY and status["server"] == f"localhost:{caches.server.port}"
    assert status["version"] is None and PASSWORD not in str(status) + str(listing)


def test_add_checkout_change_checkin_undo(caches, program, alice):
    added = alice("db.shared.add('first version')")
    assert added["versioned"] and not added["checked_out"] and (added["version"], added["latest_version"]) == (1, 1)
    assert added["can_checkout"] and not added["can_add"]
    # The file is free for everyone, and what is open now is a read-only view of version 1.
    assert alice("program.canSave()") is False
    assert caches.alice.card(caches.alice.resolve(program))["shared"] == {
        "versioned": True,
        "checked_out": False,
        "version": 1,
        "latest_version": 1,
    }

    swapped = alice("before = program\nstatus = db.shared.checkout()\n[status, before.isClosed(), program.canSave()]")
    status, old_closed, can_save = swapped
    assert status["checked_out"] and not status["exclusive"] and status["version"] == 1
    assert old_closed is True and can_save is True

    unsaved = alice.run(comment("reviewed by the test") + "\ndb.shared.checkin('too early')")["error"]
    assert unsaved["type"] == "UNSAVED_CHANGES" and "db.save()" in unsaved["hints"][0]
    saved = alice("db.save()\ndb.shared.status()")
    assert saved["modified_since_checkout"] and saved["can_checkin"] and not saved["unsaved"]
    checked_in = alice("db.shared.checkin('reviewed the header')")
    assert (checked_in["version"], checked_in["latest_version"]) == (2, 2) and checked_in["checked_out"]
    assert not checked_in["modified_since_checkout"] and not checked_in["can_checkin"]
    assert alice(f"[db.comments({HERE}), program.isClosed()]") == [{"plate": "reviewed by the test"}, False]
    history = alice("[(v.getVersion(), str(v.getComment())) for v in program.getDomainFile().getVersionHistory()]")
    assert history == [[1, "first version"], [2, "reviewed the header"]]
    assert alice("db.shared.checkin('nothing new')")["note"].startswith("nothing was saved")

    alice(comment("an edit that is thrown away") + "\ndb.save()")
    undone = alice("db.shared.undo_checkout()")
    assert not undone["checked_out"] and (undone["version"], undone["latest_version"]) == (2, 2)
    assert alice(f"db.comments({HERE})") == {"plate": "reviewed by the test"}
    assert alice("db.shared.undo_checkout()")["note"].startswith("not checked out")


def test_edits_of_the_read_only_view_cannot_be_saved_or_checked_out_away(alice):
    alice("db.shared.add('v1')")
    refused = alice.run(comment("lost") + "\ndb.save()")["error"]
    assert refused["type"] == "SAVE_REFUSED" and "db.shared.checkout()" in refused["hints"][0]
    blocked = alice.run("db.shared.checkout()")["error"]
    assert blocked["type"] == "UNSAVED_CHANGES" and "db.undo" in blocked["hints"][0]
    assert alice("db.undo()\ndb.shared.checkout()")["checked_out"] is True


def test_a_second_cache_checks_in_and_the_first_follows(alice, bob):
    alice("db.shared.add('v1')\ndb.shared.checkout()")
    seen = bob("db.shared.status()")
    assert seen["versioned"] and not seen["checked_out"] and seen["other_checkouts"] == [USER]
    refused = bob.run("db.shared.checkout(exclusive=True)")["error"]
    assert refused["type"] == "CHECKOUT_REFUSED" and "other_checkouts" in refused["hints"][0]
    bob("db.shared.checkout()\n" + comment("from bob") + "\ndb.save()")
    assert bob("db.shared.checkin('bob was here', keep_checked_out=False)")["checked_out"] is False

    behind = alice("db.shared.status()")
    assert (behind["version"], behind["latest_version"], behind["can_update"]) == (1, 2, True)
    updated = alice("db.shared.update()")
    assert (updated["version"], updated["latest_version"], updated["can_update"]) == (2, 2, False)
    assert alice(f"[db.comments({HERE}), program.isClosed()]") == [{"plate": "from bob"}, False]
    assert alice("db.shared.update()")["note"] == "already at the latest version"

    # A read-only view follows by being reopened.
    alice(comment("from alice") + "\ndb.save()\ndb.shared.checkin('alice again', keep_checked_out=False)")
    stale = bob("db.shared.status()")
    assert (stale["version"], stale["latest_version"], stale["can_update"]) == (2, 3, True)
    assert bob(f"db.comments({HERE})") == {"plate": "from bob"}
    assert bob("db.shared.update()")["version"] == 3 and bob(f"db.comments({HERE})") == {"plate": "from alice"}


def test_a_needed_merge_is_refused_and_the_work_can_be_parked(caches, program, alice, bob):
    alice("db.shared.add('v1')\ndb.shared.checkout()\n" + comment("alice's version") + "\ndb.save()")
    bob("db.shared.checkout()\n" + comment("bob's version") + "\ndb.save()")
    bob("db.shared.checkin('bob first', keep_checked_out=False)")
    for call in ("checkin('alice second')", "update()"):
        error = alice.run(f"db.shared.{call}")["error"]
        assert error["type"] == "MERGE_REQUIRED" and "undo_checkout(keep=True)" in error["hints"][0], call
    parked = alice("db.shared.undo_checkout(keep=True)")
    assert parked["kept"] == [program + ".keep"] and not parked["checked_out"] and parked["version"] == 2
    assert alice(f"db.comments({HERE})") == {"plate": "bob's version"}
    assert program + ".keep" in [item["path"] for item in caches.alice.list()["project_files"]]


def test_an_exclusive_checkout_keeps_others_out(alice, bob):
    alice("db.shared.add('v1')")
    assert alice("db.shared.checkout(exclusive=True)")["exclusive"] is True
    held = bob.run("db.shared.checkout()")["error"]
    assert held["type"] == "CHECKOUT_REFUSED" and "exclusively" in held["message"]
    assert bob("db.shared.status()")["checked_out"] is False
    alice("db.shared.undo_checkout()")
    assert bob("db.shared.checkout()")["checked_out"] is True


def test_shared_checkin_recipe_runs_from_a_private_file(alice):
    code = split_recipe(recipe_sources()["shared_checkin"])[2]
    status = alice(code)
    assert status["checked_out"] and status["exclusive"] and (status["version"], status["latest_version"]) == (2, 2)
    assert alice(f"db.comments({HERE})") == {"plate": "reviewed"}


def test_a_server_that_went_away_is_reported_without_a_prompt(caches, alice):
    """Last on purpose: it stops the server."""
    alice("db.shared.add('v1')")
    caches.server.stop()
    started = time.monotonic()
    status = alice("db.shared.status()")
    assert status["connected"] is False and "not connected" in status["note"]
    error = alice.run("db.shared.checkout()")["error"]
    assert error["type"] == "NOT_CONNECTED" and "do not try to connect" in error["hints"][0]
    assert time.monotonic() - started < 60
    assert caches.alice.list()["shared_project"]["connected"] is False
