"""db.shared and db.bsim without a JVM: what the digest and the search show, and the rules Shared enforces.

The fake project file refuses exactly what a Ghidra 12.2 server refused when the
real one was probed (tests/runtime/test_shared.py runs the same flow against it),
so a call that reaches it in the wrong state fails here as it would there.
"""

from __future__ import annotations

import dataclasses
import inspect
import threading
from types import SimpleNamespace

import pytest

from mecha_ghidra.api import bsim as bsim_module
from mecha_ghidra.api import shared as shared_module
from mecha_ghidra.api.bsim import Bsim, public_url
from mecha_ghidra.api.shared import Shared
from mecha_ghidra.config import BsimSettings, SharedProjectSettings
from mecha_ghidra.docs.digest import NOTES, build_digest, optional_classes, public_members
from mecha_ghidra.docs.index import SearchIndex
from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import Capabilities, OpenSpec
from mecha_ghidra.runtime.headless import open_domain_program, shared_state
from tests.fakes import FakeMonitor

SHARED_METHODS = ("status", "add", "checkout", "checkin", "update", "undo_checkout")
BSIM_MEMBERS = ("url", "status", "query")


# --------------------------------------------------------------------------- digest and search


def test_digest_shows_the_optional_classes_only_when_configured():
    plain = build_digest({"write": True})
    assert "class Shared" not in plain and "class Bsim" not in plain
    shared = build_digest({"write": True, "shared": True})
    assert "class Shared:  # db.shared" in shared and "class Bsim" not in shared
    for name in SHARED_METHODS:
        assert f"    def {name}(self" in shared, name
    assert "def checkin(self, comment: str, *, keep_checked_out: bool = True) -> dict" in shared
    assert "def checkout(self, exclusive: bool = False) -> dict" in shared
    bsim = build_digest({"write": True, "bsim": True})
    assert "class Bsim:  # db.bsim" in bsim and "class Shared" not in bsim
    assert "    url: str" in bsim and "    def status(self) -> dict" in bsim
    assert (
        "def query(self, refs: Ref | list[Ref] = None, *, similarity: float = 0.7, confidence: float = 0.0, "
        "max_matches: int = 10) -> list[dict]"
    ) in bsim


def test_optional_members_are_documented_and_notes_name_real_ones():
    classes = {cls.__name__: cls for cls, _path, _comment in optional_classes({"shared": True, "bsim": True})}
    assert set(classes) == {"Shared", "Bsim"}
    assert [name for name, _kind, _value in public_members(Shared)] == list(SHARED_METHODS)
    assert [name for name, _kind, _value in public_members(Bsim)] == list(BSIM_MEMBERS)
    for cls in classes.values():
        for name, kind, value in public_members(cls):
            target = value.fget if kind == "property" else value
            doc = inspect.getdoc(target)
            assert doc and len(doc.splitlines()[0]) > 20, f"{cls.__name__}.{name} needs a one-line summary"
    known = {f"{cls.__name__}.{name}" for cls in classes.values() for name, _kind, _value in public_members(cls)}
    assert {key for key in NOTES if key.split(".")[0] in classes} <= known


@pytest.mark.parametrize(
    ("features", "query", "expected"),
    [
        ({"shared": True}, "check in changes to the ghidra server", "db.shared.checkin"),
        ({"shared": True}, "commit new version", "db.shared.checkin"),
        ({"shared": True}, "checkout program shared project", "db.shared.checkout"),
        ({"shared": True}, "version control status", "db.shared.status"),
        ({"shared": True}, "update to latest version", "db.shared.update"),
        ({"shared": True}, "undo checkout discard changes", "db.shared.undo_checkout"),
        ({"shared": True}, "add to version control", "db.shared.add"),
        ({"shared": True}, "checkout checkin shared project", "recipe:shared_checkin"),
        ({"bsim": True}, "similar functions", "db.bsim.query"),
        ({"bsim": True}, "bsim database status", "db.bsim.status"),
        ({"bsim": True}, "function similarity code reuse", "recipe:bsim_similar"),
        ({"bsim": True}, "register program bsim signatures", "recipe:bsim_register"),
    ],
)
def test_search_finds_the_optional_api_and_recipes(features, query, expected):
    index = SearchIndex({"write": True, **features})
    names = [hit["name"] for hit in index.search(query, limit=8)["results"]]
    assert expected in names, names
    # Without the feature only the db.shared / db.bsim properties remain (they explain NOT_CONFIGURED).
    hidden = [hit["name"] for hit in SearchIndex({"write": True}).search(query, limit=30)["results"]]
    assert not any(name.startswith(("db.shared.", "db.bsim.", "recipe:shared", "recipe:bsim")) for name in hidden)


def test_exact_names_return_the_full_text_only_when_configured():
    index = SearchIndex({"write": True, "shared": True, "bsim": True})
    assert "keep_checked_out" in index.search("db.shared.checkin")["detail"]["text"]
    assert "same_program" in index.search("db.bsim.query")["detail"]["text"]
    assert "InsertRequest" in index.search("recipe:bsim_register")["detail"]["text"]
    plain = SearchIndex({"write": True})
    for name in ("db.shared.checkin", "db.bsim.query", "recipe:bsim_register", "recipe:shared_checkin"):
        assert "detail" not in plain.search(name), name


# --------------------------------------------------------------------------- a project file that behaves like Ghidra's


class JavaError(Exception):
    """Stands in for a Java exception: ``Shared`` reads the class name and ``getMessage()``."""

    java_class = "java.io.IOException"

    def getClass(self):  # noqa: N802 - mirrors the Java name
        return SimpleNamespace(getName=lambda: self.java_class)

    def getMessage(self):  # noqa: N802
        return self.args[0]


class FileInUse(JavaError):
    java_class = "ghidra.util.exception.FileInUseException"


class ExclusiveCheckout(JavaError):
    java_class = "ghidra.framework.store.ExclusiveCheckoutException"


class NotConnected(JavaError):
    java_class = "ghidra.framework.client.NotConnectedException"


class Repository:
    def __init__(self):
        self.connected = True
        self.reachable = True
        self.connects = 0

    def getName(self):  # noqa: N802
        return "analysis"

    def isConnected(self):  # noqa: N802
        return self.connected

    def verifyConnection(self):  # noqa: N802
        self.connected = self.connected and self.reachable  # a failed ping drops the handle, as in Ghidra
        return self.connected

    def connect(self):
        self.connects += 1
        if not self.reachable:
            raise NotConnected("Not connected to repository server")
        self.connected = True

    def getServerInfo(self):  # noqa: N802
        return SimpleNamespace(getServerName=lambda: "ghidra.example", getPortNumber=lambda: 13100)


class OpenProgram:
    """What ``getDomainObject`` hands out: writable for a private or checked-out file, else a read-only view."""

    def __init__(self, project_file: ProjectFile, read_only: bool):
        self._file = project_file
        self.read_only = read_only
        self.loaded_version = project_file.latest if read_only else None
        self.closed = False
        self.changed = False
        self.analyzed = True
        self._saved = 0

    def getName(self):  # noqa: N802
        return self._file.name

    def getDomainFile(self):  # noqa: N802
        return self._file

    def isChanged(self):  # noqa: N802
        return self.changed

    def isClosed(self):  # noqa: N802
        return self.closed

    def release(self, consumer):
        assert consumer is self._file.consumer
        self.closed = True

    @property
    def saved(self) -> int:
        return self._saved

    @saved.setter
    def saved(self, count: int) -> None:  # the fake backend counts saves this way
        assert not self.read_only, "a read-only view cannot be saved"
        self._saved = count
        if self._file.checked_out:
            self._file.modified = True


class ProjectFile:
    """A ``DomainFile`` of a shared project, with the refusals observed on a Ghidra 12.2 server."""

    def __init__(self, repository: Repository | None):
        self.name = "sample.exe"
        self.repository = repository
        self.consumer = object()
        self.versioned = self.checked_out = self.exclusive = self.modified = False
        self.version, self.latest = 1, 0
        self.other_users: list[str] = []
        self.other_exclusive = False
        self.comments: list[str] = []
        self.names = [self.name]
        self.views: list[OpenProgram] = []
        self.refreshed = 0

    # ---- the object graph Shared walks
    def getPathname(self):  # noqa: N802
        return "/" + self.name

    def getFileID(self):  # noqa: N802
        return None

    def getMetadata(self):  # noqa: N802
        return {"Executable SHA256": "source digest"}

    def getParent(self):  # noqa: N802
        return SimpleNamespace(
            getProjectData=lambda: SimpleNamespace(getRepository=lambda: self.repository, refresh=self._refresh),
            getFiles=lambda: [
                SimpleNamespace(
                    getName=lambda name=name: name,
                    isVersioned=lambda name=name: self.versioned and name == self.name,
                    getMetadata=self.getMetadata,
                )
                for name in self.names
            ],
            getPathname=lambda: "/",
        )

    def _refresh(self, force):
        self.refreshed += 1

    def _in_use(self) -> bool:
        return bool(self.views) and not self.views[-1].closed and not self.views[-1].read_only

    def _unsaved(self) -> bool:
        return self._in_use() and self.views[-1].changed

    def getDomainObject(self, consumer, upgrade, recover, monitor):  # noqa: N802
        assert consumer is self.consumer and monitor is not None
        if self._in_use():
            return self.views[-1]
        self.views.append(OpenProgram(self, read_only=self.versioned and not self.checked_out))
        return self.views[-1]

    def getReadOnlyDomainObject(self, consumer, version, monitor):  # noqa: N802
        assert consumer is self.consumer and monitor is not None
        assert self.versioned and not self.checked_out and 1 <= version <= self.latest
        view = OpenProgram(self, read_only=True)
        view.loaded_version = version
        self.views.append(view)
        return view

    # ---- state
    def isVersioned(self):  # noqa: N802
        return self.versioned

    def isCheckedOut(self):  # noqa: N802
        return self.checked_out

    def isCheckedOutExclusive(self):  # noqa: N802
        return self.exclusive

    def getVersion(self):  # noqa: N802
        return self.version if self.checked_out or not self.versioned else self.latest

    def getLatestVersion(self):  # noqa: N802
        return self.latest

    def modifiedSinceCheckout(self):  # noqa: N802
        return self.checked_out and self.modified

    def canAddToRepository(self):  # noqa: N802
        return not self.versioned and self.repository is not None

    def canCheckout(self):  # noqa: N802
        return self.versioned and not self.checked_out

    def canCheckin(self):  # noqa: N802
        return self.checked_out and self.modified

    def canMerge(self):  # noqa: N802
        return self.checked_out and self.version < self.latest

    def isHijacked(self):  # noqa: N802
        return False

    def getCheckoutStatus(self):  # noqa: N802
        return SimpleNamespace(getCheckoutId=lambda: 1, getUser=lambda: "mecha") if self.checked_out else None

    def getCheckouts(self):  # noqa: N802
        mine = [self.getCheckoutStatus()] if self.checked_out else []
        others = [
            SimpleNamespace(getCheckoutId=lambda number=number: 10 + number, getUser=lambda user=user: user)
            for number, user in enumerate(self.other_users)
        ]
        return mine + others

    # ---- operations
    def addToVersionControl(self, comment, keep, monitor):  # noqa: N802
        assert monitor is not None
        if self._unsaved():
            raise FileInUse(f"{self.name} is in use w/ unsaved changes")
        open_for_update = self._in_use()  # Ghidra then keeps the file checked out, exclusively
        self.versioned, self.version, self.latest = True, 1, 1
        self.checked_out = self.exclusive = bool(keep or open_for_update)
        self.comments.append(comment)

    def checkout(self, exclusive, monitor):
        assert monitor is not None and self.versioned and not self.checked_out
        if self.other_exclusive:
            raise ExclusiveCheckout("File checked out exclusively to another project by: alice")
        if exclusive and self.other_users:
            return False
        self.checked_out, self.exclusive, self.version, self.modified = True, bool(exclusive), self.latest, False
        return True

    def checkin(self, handler, monitor):
        assert monitor is not None
        if not self.checked_out:
            raise JavaError("File not checked out")
        if self._unsaved():
            raise JavaError("File has unsaved changes")
        if not self.modified:
            raise JavaError("File has not been modified since checkout")
        if self.version < self.latest:
            raise JavaError("Checkin failed, file requires merge which is not supported in headless mode")
        self.latest += 1
        self.version, self.modified = self.latest, False
        self.comments.append(handler.comment)
        if not (handler.keep or self._in_use()):
            self.checked_out = self.exclusive = False

    def merge(self, upgrade, monitor):
        assert monitor is not None and self.checked_out
        if self.version == self.latest:
            raise JavaError("Versioned file has not been updated since checkout")
        if self._unsaved():
            raise JavaError("File has unsaved changes")
        if self.modified:
            raise JavaError("Merge failed, merge is not supported in headless mode")
        self.version = self.latest

    def undoCheckout(self, keep):  # noqa: N802
        if self._in_use():
            raise FileInUse(f"{self.name} is in use")
        if not self.checked_out:
            raise JavaError("File not checked out")
        self.checked_out = self.exclusive = self.modified = False
        if keep:
            base = self.name + ".keep"
            candidate = base
            count = 0
            while candidate in self.names:
                count += 1
                candidate = f"{base}.{count}"
            self.names.append(candidate)


@pytest.fixture
def project_file(session, monkeypatch):
    """The fake session's program as a private file of a shared project, with ``db.shared`` attached."""
    monkeypatch.setattr(shared_module, "_dummy_monitor", FakeMonitor)
    monkeypatch.setattr(
        shared_module, "_checkin_handler", lambda comment, keep: SimpleNamespace(comment=comment, keep=keep)
    )
    credentials = SharedProjectSettings(user="mecha", password="server-secret")
    monkeypatch.setattr(session, "settings", dataclasses.replace(session.settings, shared=credentials))
    item = ProjectFile(Repository())
    handle = session.handle
    handle.domain_file, handle.consumer = item, item.consumer
    handle.program = item.getDomainObject(item.consumer, True, False, FakeMonitor())
    session.shared = Shared(session)
    return item


def code_of(result: dict) -> str:
    assert result["status"] == "error", result
    return result["error"]["type"]


def test_status_of_a_private_file(run, project_file):
    status = run("db.shared.status()")["result"]
    assert status == {
        "versioned": False,
        "checked_out": False,
        "exclusive": False,
        "version": None,
        "latest_version": None,
        "modified_since_checkout": False,
        "unsaved": False,
        "can_add": True,
        "can_checkout": False,
        "can_checkin": False,
        "can_update": False,
        "repository": "analysis",
        "server": "ghidra.example:13100",
        "connected": True,
    }
    assert "server-secret" not in str(status) and "checkin" in run("repr(db.shared)")["result"]


def test_add_checkout_edit_checkin_update_undo(run, project_file):
    added = run("db.shared.add('first version')")["result"]
    assert added["versioned"] and not added["checked_out"] and (added["version"], added["latest_version"]) == (1, 1)
    assert project_file.comments == ["first version"]
    # The add ran on the closed file (Ghidra would have kept an open one checked out) and left a read-only view.
    assert [view.closed for view in project_file.views] == [True, False] and project_file.views[-1].read_only
    assert run("db.shared.add('again')")["result"]["note"].startswith("already under version control")

    swapped = run(
        "before = program\nstatus = db.shared.checkout()\n[status, program is before, program is currentProgram]"
    )
    status, same, consistent = swapped["result"]
    assert status["checked_out"] and not status["exclusive"] and same is False and consistent is True
    assert not project_file.views[-1].read_only and project_file.views[-2].closed
    assert run("db.shared.checkout(exclusive=True)")["result"]["note"].startswith(
        "already checked out (not exclusively"
    )

    assert run("db.shared.checkin('nothing yet')")["result"]["note"].startswith("nothing was saved")
    edited = run("db.write('edit', lambda: 1)\ndb.save()\ndb.shared.status()")["result"]
    assert edited["modified_since_checkout"] and edited["can_checkin"] and not edited["unsaved"]
    checked_in = run("db.shared.checkin('  renamed the parser  ')")["result"]
    assert (checked_in["version"], checked_in["latest_version"]) == (2, 2) and checked_in["checked_out"]
    assert project_file.comments[-1] == "renamed the parser" and not checked_in["can_checkin"]
    assert len(project_file.views) == 3  # checked in on the open program: nothing was reopened

    project_file.latest = 3  # someone else checked in
    behind = run("db.shared.status()")["result"]
    assert behind["can_update"] and (behind["version"], behind["latest_version"]) == (2, 3)
    assert run("db.shared.update()")["result"]["version"] == 3
    assert run("db.shared.update()")["result"]["note"] == "already at the latest version"

    undone = run("db.shared.undo_checkout()")["result"]
    assert not undone["checked_out"] and undone["version"] == 3 and "kept" not in undone
    assert project_file.views[-1].read_only and project_file.views[-2].closed
    assert run("db.shared.undo_checkout()")["result"]["note"].startswith("not checked out")


def test_checkin_that_gives_the_checkout_up_runs_on_the_closed_file(run, project_file):
    run("db.shared.add('v1')\ndb.shared.checkout(exclusive=True)\ndb.write('edit', lambda: 1)\ndb.save()")
    assert project_file.exclusive
    result = run("db.shared.checkin('done', keep_checked_out=False)")
    status = result["result"]
    assert not status["checked_out"] and (status["version"], status["latest_version"]) == (2, 2)
    assert "requested keep_checked_out=False, checked_out=False" in result["changes"][0]["example"]
    assert project_file.views[-1].read_only


def test_another_consumer_prevents_discard_and_checkout_release(run, session, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('dirty', lambda: 1)")
    held = session.handle.program
    monkeypatch.setattr(held, "release", lambda consumer: None)

    refused = run("db.shared.undo_checkout()")
    assert code_of(refused) == "FILE_IN_USE"
    assert refused["unsaved"] and not refused["modified"] and "changes" not in refused
    assert session.handle.program is held and held.changed and project_file.checked_out

    run("db.save()")
    committed = run("db.shared.checkin('v2', keep_checked_out=False)")
    state = committed["result"]
    assert state["checked_out"] and state["version"] == 2 and not state["modified_since_checkout"]
    assert "kept the checkout" in state["note"]
    (change,) = committed["changes"]
    assert change["kind"] == "checkin" and "version 2" in change["example"]
    assert "requested keep_checked_out=False, checked_out=True" in change["example"]


def test_checkin_records_the_version_when_checkout_state_is_unavailable(run, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('edit', lambda: 1)\ndb.save()")
    checkin = project_file.checkin

    def unavailable():
        raise JavaError("checkout unavailable")

    def checkin_then_disconnect(*args):
        checkin(*args)
        monkeypatch.setattr(project_file, "isCheckedOut", unavailable)

    monkeypatch.setattr(project_file, "checkin", checkin_then_disconnect)
    result = run("db.shared.checkin('v2')")
    assert code_of(result) == "SHARED_FAILED" and project_file.latest == 2
    (change,) = result["changes"]
    assert change["kind"] == "checkin" and "version 2" in change["example"]
    assert "checked_out=unknown" in change["example"]


def test_read_only_view_follows_the_latest_version_by_reopening(run, project_file, session):
    run("db.shared.add('v1')")
    project_file.latest = 2
    stale = run("db.shared.status()")["result"]
    assert (stale["version"], stale["latest_version"], stale["can_update"]) == (1, 2, True)
    card = shared_state(project_file, view_version=session.handle.view_version)
    assert card["version"] == stale["version"] and card["latest_version"] == stale["latest_version"]
    assert shared_state(project_file)["version"] == 2  # project file listing
    views = len(project_file.views)
    assert run("db.shared.update()")["result"]["version"] == 2 and len(project_file.views) == views + 1
    assert session.handle.view_version == 2


def test_view_uses_the_requested_version_when_a_checkin_races_the_read(run, project_file, session, monkeypatch):
    run("db.shared.add('v1')")
    project_file.latest = 2
    read = project_file.getReadOnlyDomainObject

    def racing_read(consumer, version, monitor):
        project_file.latest = 3
        return read(consumer, version, monitor)

    monkeypatch.setattr(project_file, "getReadOnlyDomainObject", racing_read)
    state = run("db.shared.update()")["result"]
    assert session.handle.program.loaded_version == session.handle.view_version == state["version"] == 2
    assert state["latest_version"] == 3 and state["can_update"]
    assert run("db.shared.update()")["result"]["version"] == session.handle.program.loaded_version == 3


def test_a_missing_version_does_not_open_an_unpinned_copy(project_file):
    project_file.versioned = True
    project_file.latest = -1
    with pytest.raises(MechaError, match="VERSION_UNAVAILABLE"):
        open_domain_program(project_file, project_file.consumer, FakeMonitor())
    assert len(project_file.views) == 1


def cancel_after_call(session, target, name, code, monkeypatch):
    """Cancel from another thread at a specific step in a shared operation."""
    entered, resume = threading.Event(), threading.Event()
    original = getattr(target, name)

    def pause(*args):
        value = original(*args)
        entered.set()
        assert resume.wait(5)
        return value

    monkeypatch.setattr(target, name, pause)
    job = session.workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute(code, timeout=10, max_output_chars=1000), wait=5)
    try:
        assert entered.wait(5), job.result
        assert job.cancel()
    finally:
        resume.set()
    assert job.done.wait(5) and job.result["status"] == "cancelled", job.result
    return job.result


@pytest.mark.parametrize("step", ["_refresh", "unsaved", "release"])
def test_undo_checkout_cancellation_boundary(step, run, session, project_file, monkeypatch):
    run(
        "db.shared.add('v1')\ndb.shared.checkout()\ndb.write('saved', lambda: 1)\ndb.save()\ndb.write('dirty', lambda: 2)"
    )
    program = session.handle.program
    assert program.changed and project_file.modified
    target = {"_refresh": session.shared, "unsaved": session.backend, "release": program}[step]
    result = cancel_after_call(session, target, step, "db.shared.undo_checkout()", monkeypatch)
    if step == "release":
        assert program.closed and not project_file.checked_out and not project_file.modified
        assert result["modified"] and not result["unsaved"] and result["changes"][0]["kind"] == "undo_checkout"
        assert run("program.isClosed(), db.shared.status()['version']")["result"] == [False, 1]
    else:
        assert session.handle.program is program and not program.closed and program.changed
        assert project_file.checked_out and project_file.modified
        assert not result["modified"] and result["unsaved"]


def test_cancel_after_checkout_granted_still_opens_the_writable_program(run, session, project_file, monkeypatch):
    run("db.shared.add('v1')")
    old = session.handle.program
    result = cancel_after_call(session, project_file, "checkout", "db.shared.checkout(exclusive=True)", monkeypatch)
    assert result["modified"] and result["changes"][0]["kind"] == "checkout"
    assert "exclusive=True" in result["changes"][0]["example"]
    assert project_file.checked_out and old.closed
    assert not session.handle.program.read_only and session.handle.view_version is None
    assert run("db.write('edit', lambda: 1)\ndb.save()")["status"] == "ok"


def test_cancel_after_add_reports_the_created_version(session, project_file, monkeypatch):
    result = cancel_after_call(session, project_file, "addToVersionControl", "db.shared.add('v1')", monkeypatch)
    assert project_file.versioned and project_file.latest == 1 and result["modified"]
    assert result["changes"][0]["kind"] == "add" and "version 1" in result["changes"][0]["example"]


@pytest.mark.parametrize("keep", [True, False])
def test_cancel_after_checkin_reports_only_the_committed_version(run, session, project_file, monkeypatch, keep):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('edit', lambda: 1)\ndb.save()")
    checkin = project_file.checkin

    def another_checkin(*args):
        checkin(*args)
        project_file.latest += 1  # another client checked in before our reopen

    monkeypatch.setattr(project_file, "checkin", another_checkin)
    code = f"db.shared.checkin('private comment', keep_checked_out={keep!r})"
    result = cancel_after_call(session, project_file, "checkin", code, monkeypatch)
    assert result["modified"] and not result["unsaved"] and project_file.latest == 3
    assert project_file.checked_out == keep
    (change,) = result["changes"]
    assert change["kind"] == "checkin" and "version 2" in change["example"]
    assert f"keep_checked_out={keep!r}" in change["example"] and "private comment" not in change["example"]


def test_a_status_failure_does_not_hide_a_successful_checkin(run, session, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('edit', lambda: 1)\ndb.save()")

    def fail_status(_repository):
        raise JavaError("status unavailable")

    monkeypatch.setattr(session.shared, "_state", fail_status)
    result = run("db.shared.checkin('v2')")
    assert code_of(result) == "SHARED_FAILED" and project_file.latest == 2
    assert result["modified"] and result["changes"][0]["kind"] == "checkin"
    assert "version 2" in result["changes"][0]["example"]


@pytest.mark.parametrize("checkout", [True, False])
def test_cancel_after_update_reports_the_version_loaded(run, session, project_file, monkeypatch, checkout):
    run("db.shared.add('v1')")
    if checkout:
        run("db.shared.checkout()")
    project_file.latest = 2
    step = "merge" if checkout else "getReadOnlyDomainObject"
    result = cancel_after_call(session, project_file, step, "db.shared.update()", monkeypatch)
    assert result["modified"] and not result["unsaved"]
    assert result["changes"][0]["kind"] == "update" and "version 2" in result["changes"][0]["example"]
    assert run("db.shared.status()")["result"]["version"] == 2
    assert not run("db.shared.update()")["modified"]


def test_discard_does_not_search_for_backups(run, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()")
    folder = project_file.getParent()
    folder.getFiles = lambda: pytest.fail("keep=False does not list the folder")
    monkeypatch.setattr(project_file, "getParent", lambda: folder)
    result = run("db.shared.undo_checkout(keep=False)")["result"]
    assert not result["checked_out"] and "kept" not in result


def test_keep_only_reports_a_new_local_copy_of_this_program(run, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()")
    folder = project_file.getParent()
    get_files = folder.getFiles
    project_file.names.append("sample.exe.keep")
    concurrent = []

    def undo(keep):
        actual_undo(keep)
        for name, shared, digest in (
            ("other.exe", False, "source digest"),
            ("sample.exe.keep.txt", False, "source digest"),
            ("sample.exe.keep.2", True, "source digest"),
            ("sample.exe.keep.3", False, "different digest"),
        ):
            concurrent.append(
                SimpleNamespace(
                    getName=lambda name=name: name,
                    isVersioned=lambda shared=shared: shared,
                    getMetadata=lambda digest=digest: {"Executable SHA256": digest},
                )
            )

    actual_undo = project_file.undoCheckout
    folder.getFiles = lambda: get_files() + concurrent
    monkeypatch.setattr(project_file, "getParent", lambda: folder)
    monkeypatch.setattr(project_file, "undoCheckout", undo)
    assert run("db.shared.undo_checkout(keep=True)")["result"]["kept"] == ["/sample.exe.keep.1"]


def test_keep_does_not_guess_between_indistinguishable_copies(run, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()")
    actual_undo = project_file.undoCheckout

    def undo(keep):
        actual_undo(keep)
        project_file.names.append("sample.exe.keep.1")

    monkeypatch.setattr(project_file, "undoCheckout", undo)
    result = run("db.shared.undo_checkout(keep=True)")["result"]
    assert not result["checked_out"] and "kept" not in result and "could not be identified" in result["note"]


def test_refused_undo_after_release_reports_only_the_lost_unsaved_edits(run, session, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('dirty', lambda: 1)")
    old = session.handle.program

    def refuse(keep):
        raise FileInUse("Checkout still in use")

    monkeypatch.setattr(project_file, "undoCheckout", refuse)
    result = cancel_after_call(session, old, "release", "db.shared.undo_checkout()", monkeypatch)
    assert old.closed and project_file.checked_out and not session.handle.program.read_only
    assert result["modified"] and not result["unsaved"]
    assert [change["kind"] for change in result["changes"]] == ["discard"]


def test_a_temporary_release_does_not_lose_the_session_or_its_leases(
    workspace, session, project_file, monkeypatch, backend
):
    entered, resume = threading.Event(), threading.Event()
    add = project_file.addToVersionControl

    def pause_add(*args):
        assert project_file.views[-1].closed
        entered.set()
        assert resume.wait(5)
        add(*args)

    def unsaved(handle):
        assert not handle.program.closed
        return handle.program.changed

    monkeypatch.setattr(backend, "unsaved", unsaved)
    monkeypatch.setattr(project_file, "addToVersionControl", pause_add)
    key = session.key
    assert workspace.resolve(key, "viewer") is session
    assert workspace.resolve(key, "departing") is session
    job = workspace.jobs.create("execute", key)
    job.owner = "viewer"
    execute = session.execute("token = 42\ndb.shared.add('v1')", timeout=10, max_output_chars=1000)
    assert session.submit(job, execute, wait=5)
    try:
        assert entered.wait(5)
        listing = workspace.list("viewer")
        assert listing["current"] == key
        (entry,) = listing["programs"]
        assert entry["program"] == key and entry["busy_with"]["kind"] == "execute"
        assert "error" not in entry and "unsaved" not in entry
        assert workspace.resolve(key, "viewer") is session
        assert workspace.close(key, False, "departing")["released"]
        again = workspace.start_open(OpenSpec(path=key))
        assert again.done.wait(2) and again.result["already_open"] and again.result["busy_with"]
    finally:
        resume.set()
    assert job.done.wait(5) and job.result["status"] == "ok"
    assert workspace.resolve(key, "viewer") is session
    after = workspace.jobs.create("execute", key)
    after.owner = "viewer"
    read = session.execute("token, program is currentProgram, program.isClosed()", timeout=5, max_output_chars=1000)
    assert session.submit(after, read, wait=5)
    assert after.done.wait(5) and after.result["result"] == [42, True, False]
    workspace.close(key, False, "viewer")
    assert [view.closed for view in project_file.views] == [True, True]


@pytest.mark.parametrize("changed", ["project", "view", "both"])
def test_replacement_during_reopen_releases_the_new_consumer_and_invalidates_leases(
    workspace, session, project_file, monkeypatch, run, changed
):
    monkeypatch.setattr(project_file, "getFileID", lambda: "original")
    assert run("db.shared.add('v1')")["status"] == "ok"
    project_file.latest = 2
    old = session.handle.program
    waiting = workspace.select(session.key, "waiting")
    read = project_file.getReadOnlyDomainObject

    def replace(*args):
        assert old.closed
        view = read(*args)
        # The project's file resolves the path afresh. The read-only proxy
        # carries the ID at the moment Ghidra acquired it.
        identity = "original" if changed == "project" else "replacement"
        proxy = SimpleNamespace(getPathname=project_file.getPathname, getFileID=lambda: identity)
        monkeypatch.setattr(view, "getDomainFile", lambda: proxy)
        if changed != "view":
            monkeypatch.setattr(project_file, "getFileID", lambda: "replacement")
        return view

    monkeypatch.setattr(project_file, "getReadOnlyDomainObject", replace)
    result = run("db.shared.update()\ndb.shared.checkout()")
    assert code_of(result) == "PROGRAM_CHANGED"
    assert not result.get("changes") and not project_file.checked_out
    assert session.handle.program is old and session.closed and all(view.closed for view in project_file.views)
    assert session.key not in workspace.visible_keys("waiting")
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.validate(waiting)


def test_replacement_after_checkin_preserves_the_committed_change(run, project_file, session, monkeypatch):
    monkeypatch.setattr(project_file, "getFileID", lambda: "original")
    setup = run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('edit', lambda: 1)\ndb.save()")
    assert setup["status"] == "ok"
    checkin = project_file.checkin

    def checkin_then_replace(*args):
        checkin(*args)
        monkeypatch.setattr(project_file, "getFileID", lambda: "replacement")

    monkeypatch.setattr(project_file, "checkin", checkin_then_replace)
    result = run("db.shared.checkin('v2', keep_checked_out=False)\ndb.shared.checkout()")
    assert code_of(result) == "PROGRAM_CHANGED" and session.closed
    assert result["modified"] and [change["kind"] for change in result["changes"]] == ["checkin"]
    assert project_file.comments == ["v1", "v2"] and not project_file.checked_out
    assert all(view.closed for view in project_file.views)


def test_a_failed_reopen_invalidates_a_waiting_execution(workspace, session, project_file, monkeypatch, run):
    binding = workspace.select(session.key, "waiting")

    def failed_reopen(*args):
        workspace.validate(binding)  # temporary release looks open until the reopen fails
        raise JavaError("Cannot reopen")

    monkeypatch.setattr(project_file, "getReadOnlyDomainObject", failed_reopen)
    result = run("db.shared.add('v1')")
    assert code_of(result) == "REOPEN_FAILED"
    assert result["modified"] and result["changes"][0]["kind"] == "add"
    assert project_file.views[-1].closed
    assert session.closed and session.key not in workspace.visible_keys("waiting")
    job = workspace.jobs.create("execute", session.key)
    job.owner = "waiting"
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.submit_owned(binding, job, session.execute("program.isClosed()", timeout=5, max_output_chars=1000))
    assert not workspace.list()["programs"]


def test_mutating_calls_are_refused_in_read_only_mode_and_in_the_gui(run, session, project_file, monkeypatch):
    monkeypatch.setattr(session, "settings", dataclasses.replace(session.settings, read_only=True))
    for call in ("add('x')", "checkout()", "checkin('x')", "update()", "undo_checkout()"):
        assert code_of(run(f"db.shared.{call}")) == "READ_ONLY", call
    assert run("db.shared.status()")["status"] == "ok"
    monkeypatch.setattr(session, "settings", dataclasses.replace(session.settings, read_only=False))
    monkeypatch.setattr(session.backend, "capabilities", Capabilities(gui=True))
    error = run("db.shared.checkout()")["error"]
    assert error["type"] == "GUI_UNSUPPORTED" and "user" in error["hints"][0]
    assert project_file.views[-1].closed is False and not project_file.versioned


def test_unsaved_changes_and_open_transactions_are_refused(run, session, backend, project_file):
    assert code_of(run("db.write('edit', lambda: 1)\ndb.shared.add('v1')")) == "UNSAVED_CHANGES"
    run("db.save()\ndb.shared.add('v1')\ndb.shared.checkout()")
    unsaved = run("db.write('edit', lambda: 1)\ndb.shared.checkin('x')")["error"]
    assert unsaved["type"] == "UNSAVED_CHANGES" and "db.save()" in unsaved["hints"][0]
    assert code_of(run("db.shared.undo_checkout(keep=True)")) == "UNSAVED_CHANGES"
    project_file.latest = 2
    assert code_of(run("db.shared.update()")) == "UNSAVED_CHANGES"
    project_file.latest = 1
    assert project_file.comments == ["v1"] and project_file.checked_out
    run("db.save()")
    inside = run("db.write('group', lambda: db.shared.checkin('x'))")["error"]
    assert inside["type"] == "OPEN_TRANSACTION"
    backend.leaked = {"description": "raw", "id": 7, "open_subtransactions": ["raw"]}
    assert code_of(run("db.shared.checkin('x')")) == "OPEN_TRANSACTION"
    backend.leaked = None
    assert run("db.shared.checkin('x')")["result"]["version"] == 2


def test_edits_of_a_read_only_view_block_checkout_with_the_way_out(run, project_file):
    run("db.shared.add('v1')")
    error = run("db.write('edit', lambda: 1)\ndb.shared.checkout()")["error"]
    assert error["type"] == "UNSAVED_CHANGES" and "db.undo" in error["hints"][0]
    assert not project_file.checked_out and not project_file.views[-1].closed


def test_wrong_state_errors_name_the_next_step(run, project_file):
    not_versioned = run("db.shared.checkout()")["error"]
    assert not_versioned["type"] == "NOT_VERSIONED" and "db.shared.add" in not_versioned["hints"][0]
    assert code_of(run("db.shared.checkin('x')")) == "NOT_VERSIONED"
    assert code_of(run("db.shared.update()")) == "NOT_VERSIONED"
    assert code_of(run("db.shared.add('  ')")) == "BAD_ARGUMENT"
    run("db.shared.add('v1')")
    not_checked_out = run("db.shared.checkin('x')")["error"]
    assert not_checked_out["type"] == "NOT_CHECKED_OUT" and "db.shared.checkout()" in not_checked_out["hints"][0]
    assert code_of(run("db.shared.checkin('')")) == "BAD_ARGUMENT"


def test_a_check_in_or_update_that_needs_a_merge_is_refused_before_ghidra_tries(run, project_file):
    run("db.shared.add('v1')\ndb.shared.checkout()\ndb.write('edit', lambda: 1)\ndb.save()")
    project_file.latest = 2
    for call in ("checkin('mine')", "update()"):
        error = run(f"db.shared.{call}")["error"]
        assert error["type"] == "MERGE_REQUIRED" and "undo_checkout(keep=True)" in error["hints"][0], call
    assert project_file.comments == ["v1"] and (project_file.version, project_file.modified) == (1, True)
    kept = run("db.shared.undo_checkout(keep=True)")["result"]
    assert kept["kept"] == ["/sample.exe.keep"] and not kept["checked_out"] and kept["version"] == 2


def test_refused_checkouts_and_other_checkouts(run, project_file):
    run("db.shared.add('v1')")
    project_file.other_users = ["alice"]
    assert run("db.shared.status()")["result"]["other_checkouts"] == ["alice"]
    refused = run("db.shared.checkout(exclusive=True)")["error"]
    assert refused["type"] == "CHECKOUT_REFUSED" and "merge" in refused["hints"][0]
    project_file.other_exclusive = True
    held = run("db.shared.checkout()")["error"]
    assert held["type"] == "CHECKOUT_REFUSED" and "alice" in held["message"]
    assert not project_file.checked_out and len(project_file.views) == 2  # nothing was reopened for a refusal


def test_a_failed_operation_leaves_the_program_open(run, session, project_file, monkeypatch):
    run("db.shared.add('v1')\ndb.shared.checkout()")

    def broken(keep):
        raise JavaError("the repository went away")

    monkeypatch.setattr(project_file, "undoCheckout", broken)
    error = run("db.shared.undo_checkout()")["error"]
    assert error["type"] == "SHARED_FAILED" and "the repository went away" in error["message"]
    assert session.handle.program is project_file.views[-1] and not session.handle.program.closed
    assert run("db.shared.status()")["result"]["checked_out"] is True


def test_connection_is_made_only_with_installed_credentials(run, session, project_file, monkeypatch):
    repository = project_file.repository
    repository.connected = False
    assert run("db.shared.status()")["result"]["connected"] is True and repository.connects == 1
    repository.reachable = False  # the server went away: the handle is still there until someone pings
    assert repository.isConnected()
    offline = run("db.shared.status()")["result"]
    assert offline["connected"] is False and "not connected" in offline["note"]
    down = run("db.shared.add('v1')")["error"]
    assert down["type"] == "NOT_CONNECTED" and "do not try to connect" in down["hints"][0]
    attempts = repository.connects
    monkeypatch.setattr(session, "settings", dataclasses.replace(session.settings, shared=None))
    assert code_of(run("db.shared.add('v1')")) == "NOT_CONNECTED" and repository.connects == attempts


def test_a_local_project_is_reported_and_refused(run, session, project_file):
    project_file.repository = None
    status = run("db.shared.status()")["result"]
    assert status["connected"] is False and status["repository"] is None and "not a shared" in status["note"]
    assert not any(status[key] for key in ("can_add", "can_checkout", "can_checkin", "can_update"))
    error = run("db.shared.add('v1')")["error"]
    assert error["type"] == "NOT_SHARED_PROJECT" and "Shared Project" in error["hints"][0]


# --------------------------------------------------------------------------- BSim without a JVM


def test_public_url_drops_the_password_only():
    assert public_url("postgresql://bob:s3cret@db.example:5432/bsim") == "postgresql://bob@db.example:5432/bsim"
    assert public_url("postgresql://:s3cret@db.example/bsim") == "postgresql://db.example/bsim"
    assert public_url("https://bob:p%40ss@[::1]:9200/bsim") == "https://bob@[::1]:9200/bsim"
    for url in ("postgresql://bob@db.example/bsim", "file:/data/bsim/malware", "elastic://es.example/bsim"):
        assert public_url(url) == url
    assert "s3cret" not in public_url("postgresql://bob:s3cret@db.example:notaport/bsim")


def test_bsim_keeps_the_password_out_of_everything_it_shows(session):
    plain = Bsim(session, BsimSettings(url="postgresql://bob@db.example/bsim", password="s3cret"))
    assert plain.url == "postgresql://bob@db.example/bsim" and "s3cret" not in repr(plain)
    # PostgreSQL gets its password through Ghidra's connection pool, never through the URL.
    assert plain._connection_url() == plain.url
    embedded = Bsim(session, BsimSettings(url="postgresql://bob:in-url@db.example/bsim"))
    assert embedded.url == "postgresql://bob@db.example/bsim" and embedded._password() == "in-url"
    elastic = Bsim(session, BsimSettings(url="elastic://bob@es.example:9200/bsim", password="p@ss word"))
    assert elastic.url == "elastic://bob@es.example:9200/bsim"
    assert elastic._connection_url() == "elastic://bob:p%40ss%20word@es.example:9200/bsim"
    assert elastic._scrub(f"cannot reach {elastic._connection_url()} (p@ss word)").count("***") == 2
    local = Bsim(session, BsimSettings(url="file:/data/bsim/malware", password="unused"))
    assert local._connection_url() == local.url == "file:/data/bsim/malware"


@pytest.mark.parametrize(
    ("text", "category", "code"),
    [
        ("Could not authenticate with database", "Authentication", "BSIM_AUTHENTICATION_FAILED"),
        ("Authentication cancelled by user", "AuthenticationCancelled", "BSIM_AUTHENTICATION_FAILED"),
        ('database "bsim" does not exist', "Nodatabase", "BSIM_DATABASE_NOT_FOUND"),
        ("Database already in use by another process", "Initialization", "BSIM_DATABASE_BUSY"),
        ("Connection to db.example:5432 refused", "Initialization", "BSIM_UNREACHABLE"),
        ("The connection attempt timed out", None, "BSIM_UNREACHABLE"),
        ("Bad database URL: unknown protocol: ftp", None, "BSIM_BAD_URL"),
        ("vector type mismatch", "Fatal", "BSIM_FAILED"),
    ],
)
def test_bsim_failures_get_a_code_and_a_hint(session, text, category, code):
    bsim = Bsim(session, BsimSettings(url="postgresql://bob@db.example/bsim", password="s3cret"))
    error = bsim._failure("BSIM_FAILED", f"{text} (s3cret)", category)
    assert error.code == code and error.hint and "s3cret" not in error.message


def test_bsim_guard_refuses_only_bsim_password_requests():
    calls = []

    class Inner:
        def processPasswordCallbacks(self, title, server_type, *rest):  # noqa: N802
            calls.append(server_type)
            return True

        def getAuthenticator(self):  # noqa: N802
            return "authenticator"

    guard = bsim_module._Guard(Inner())
    assert guard.processPasswordCallbacks("BSim Database Authentication", "BSim DB Server", "db") is False
    assert guard.processPasswordCallbacks("Ghidra Server Authentication", "Repository Server", "host") is True
    assert calls == ["Repository Server"] and guard.getAuthenticator() == "authenticator"
