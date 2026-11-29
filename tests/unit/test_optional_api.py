"""db.shared and db.bsim without a JVM: what the digest and the search show, and the rules Shared enforces.

The fake project file refuses exactly what a Ghidra 12.2 server refused when the
real one was probed (tests/runtime/test_shared.py runs the same flow against it),
so a call that reaches it in the wrong state fails here as it would there.
"""

from __future__ import annotations

import dataclasses
import inspect
from types import SimpleNamespace

import pytest

from mecha_ghidra.api import bsim as bsim_module
from mecha_ghidra.api import shared as shared_module
from mecha_ghidra.api.bsim import Bsim, public_url
from mecha_ghidra.api.shared import Shared
from mecha_ghidra.config import BsimSettings, SharedProjectSettings
from mecha_ghidra.docs.digest import NOTES, build_digest, optional_classes, public_members
from mecha_ghidra.docs.index import SearchIndex
from mecha_ghidra.runtime.backend import Capabilities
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
        self.closed = False
        self.changed = False
        self.analyzed = True
        self._saved = 0

    def getName(self):  # noqa: N802
        return self._file.name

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
    def getParent(self):  # noqa: N802
        return SimpleNamespace(
            getProjectData=lambda: SimpleNamespace(getRepository=lambda: self.repository, refresh=self._refresh),
            getFiles=lambda: [SimpleNamespace(getName=lambda name=name: name) for name in self.names],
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
        self.views.append(OpenProgram(self, read_only=self.versioned and not self.checked_out))
        return self.views[-1]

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
            self.names.append(self.name + ".keep")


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
    status = run("db.shared.checkin('done', keep_checked_out=False)")["result"]
    assert not status["checked_out"] and (status["version"], status["latest_version"]) == (2, 2)
    assert project_file.views[-1].read_only


def test_read_only_view_follows_the_latest_version_by_reopening(run, project_file):
    run("db.shared.add('v1')")
    project_file.latest = 2
    stale = run("db.shared.status()")["result"]
    assert (stale["version"], stale["latest_version"], stale["can_update"]) == (1, 2, True)
    views = len(project_file.views)
    assert run("db.shared.update()")["result"]["version"] == 2 and len(project_file.views) == views + 1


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
