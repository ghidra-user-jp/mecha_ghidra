"""``db.shared``: version control of the open program in a shared (Ghidra Server) project.

Rules carried over from v1 and checked again against a Ghidra 12.2 server:

* a versioned file that is not checked out opens as a read-only copy whose own
  ``getDomainFile()`` is a proxy, so the project's ``DomainFile`` is the one to
  ask, and after a checkout the copy must be replaced by a fresh
  ``getDomainObject``;
* Ghidra keeps a file checked out while it is open (exclusively after an add)
  and refuses to undo a checkout of an open file, so add, undo-checkout and a
  check-in that gives the checkout up release the program object, run, and
  open the program again on the same handle;
* check-in and update work on the open program, but only when it is saved and
  no transaction is open;
* headless Ghidra cannot merge: a check-in or an update that needs one fails,
  which is said up front as ``MERGE_REQUIRED`` instead of after the attempt;
* nothing here asks for a password: a lost connection is re-established only
  with the credentials installed at start-up.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from mecha_ghidra.errors import GUI_UNSUPPORTED, OPEN_TRANSACTION, READ_ONLY, MechaError
from mecha_ghidra.runtime.headless import open_domain_program

NOT_SHARED_PROJECT = "NOT_SHARED_PROJECT"
NOT_CONNECTED = "NOT_CONNECTED"
NOT_VERSIONED = "NOT_VERSIONED"
NOT_CHECKED_OUT = "NOT_CHECKED_OUT"
UNSAVED_CHANGES = "UNSAVED_CHANGES"
MERGE_REQUIRED = "MERGE_REQUIRED"
CHECKOUT_REFUSED = "CHECKOUT_REFUSED"

_TELL_THE_USER = "Tell the user; do not try to connect or log in yourself."
_MERGE_HINT = (
    "Headless Ghidra cannot merge. Either the user merges in the Ghidra GUI, or call "
    "db.shared.undo_checkout(keep=True) (your saved version stays in the project as '<name>.keep'), "
    "then db.shared.checkout(exclusive=True) and make the edits again on the latest version."
)
_READ_ONLY_VIEW_HINT = (
    "This program object is a read-only view of the versioned file: its edits cannot be saved or carried over. "
    "Undo them (db.undo(n) for db edits, program.undo() for raw ones), run this call again, then redo the edits."
)


def _dummy_monitor() -> Any:
    from ghidra.util.task import TaskMonitor

    return TaskMonitor.DUMMY


def _checkin_handler(comment: str, keep_checked_out: bool) -> Any:
    from ghidra.framework.data import DefaultCheckinHandler

    return DefaultCheckinHandler(comment, keep_checked_out, False)


def _kept_copy(folder: Any, name: str, before: set[str], digest: Any) -> str | None:
    """Ghidra renames the local copy to name.keep, name.keep.1, ... with a new file ID."""
    pattern = re.compile(re.escape(name) + r"\.keep(?:\.[1-9][0-9]*)?")
    candidates = []
    for item in folder.getFiles():
        candidate = str(item.getName())
        if candidate in before or not pattern.fullmatch(candidate) or item.isVersioned():
            continue
        if digest and item.getMetadata().get("Executable SHA256") != digest:
            continue
        candidates.append(candidate)
    if len(candidates) != 1:
        return None
    return f"{str(folder.getPathname()).rstrip('/')}/{candidates[0]}"


def _java_class(exc: BaseException) -> str:
    get_class = getattr(exc, "getClass", None)
    if callable(get_class):
        try:
            return str(get_class().getName())
        except Exception:
            pass
    return type(exc).__name__


def _java_message(exc: BaseException) -> str:
    get_message = getattr(exc, "getMessage", None)
    text = None
    if callable(get_message):
        try:
            text = get_message()
        except Exception:
            text = None
    return str(text) if text else str(exc)


def _failure(operation: str, exc: BaseException) -> MechaError:
    """A Ghidra failure as a ``MechaError`` with the way out, chosen by exception class and text."""
    name, text = _java_class(exc), _java_message(exc)
    message = f"{operation} failed: {text}"
    if "NotConnected" in name or "ConnectException" in name:
        return MechaError(
            NOT_CONNECTED, message, hint="The Ghidra Server cannot be reached or refused the login. " + _TELL_THE_USER
        )
    if "ExclusiveCheckout" in name:
        return MechaError(
            CHECKOUT_REFUSED,
            message,
            hint="Another checkout holds the file exclusively. db.shared.status() shows whose; try again when it is checked in.",
        )
    if "merge" in text.lower():
        return MechaError(MERGE_REQUIRED, message, hint=_MERGE_HINT)
    if "FileInUse" in name:
        return MechaError(
            "FILE_IN_USE",
            message,
            hint="End open transactions and release any other consumers holding the program. "
            "Check db.shared.status() for unsaved changes before retrying.",
        )
    if "UserAccess" in name or "ReadOnly" in name:
        return MechaError(
            "ACCESS_DENIED",
            message,
            hint="The server user has no write permission in this repository. " + _TELL_THE_USER,
        )
    return MechaError("SHARED_FAILED", message, hint="db.shared.status() shows the current version-control state.")


class Shared:
    """Version control of the open program in a shared (Ghidra Server) project."""

    def __init__(self, session: Any):
        self._session = session

    # ------------------------------------------------------------------ plumbing

    def _file(self) -> Any:
        domain_file = self._session.handle.domain_file
        if domain_file is None:
            raise MechaError(NOT_SHARED_PROJECT, f"{self._session.name} is not a file of a Ghidra project")
        return domain_file

    def _monitor(self) -> Any:
        return self._session.monitor or _dummy_monitor()

    def _project_data(self) -> Any:
        parent = self._file().getParent()
        return None if parent is None else parent.getProjectData()

    def _repository(self, *, required: bool) -> Any:
        """The project's repository, connected if that is possible without asking anyone."""
        data = self._project_data()
        repository = None if data is None else data.getRepository()
        if repository is None:
            if required:
                raise MechaError(
                    NOT_SHARED_PROJECT,
                    "this project is not a shared (Ghidra Server) project",
                    hint="The user creates one in Ghidra (File > New Project > Shared Project) and starts this "
                    "server on it with --project-location. " + _TELL_THE_USER,
                )
            return None
        # isConnected() only says that a handle exists; the ping finds a server that has gone away.
        if repository.isConnected() and repository.verifyConnection():
            return repository
        failure = "the Ghidra Server connection is down"
        # Without installed credentials Ghidra's default headless authenticator answers; it cannot log in.
        if self._session.settings.shared is not None:
            try:
                repository.connect()
            except Exception as exc:
                failure = f"connecting to the Ghidra Server failed: {_java_message(exc)}"
        if required and not repository.isConnected():
            raise MechaError(
                NOT_CONNECTED,
                failure,
                hint="The server must be running and this server started with --ghidra-server-user and "
                "--ghidra-server-password-env. " + _TELL_THE_USER,
            )
        return repository

    def _state(self, repository: Any) -> dict[str, Any]:
        domain_file = self._file()
        versioned = bool(domain_file.isVersioned())
        checked_out = versioned and bool(domain_file.isCheckedOut())
        latest = int(domain_file.getLatestVersion()) if versioned else None
        view_version = self._session.handle.view_version
        if checked_out:
            version: int | None = int(domain_file.getVersion())
        else:
            version = latest if view_version is None else view_version
        state: dict[str, Any] = {
            "versioned": versioned,
            "checked_out": checked_out,
            "exclusive": checked_out and bool(domain_file.isCheckedOutExclusive()),
            "version": version,
            "latest_version": latest,
            "modified_since_checkout": checked_out and bool(domain_file.modifiedSinceCheckout()),
            "unsaved": bool(self._session.handle.program.isChanged()),
            "can_add": bool(domain_file.canAddToRepository()),
            "can_checkout": bool(domain_file.canCheckout()),
            "can_checkin": bool(domain_file.canCheckin()),
            "can_update": bool(domain_file.canMerge()) if checked_out else versioned and version != latest,
        }
        if domain_file.isHijacked():
            # A private file with the name of a repository file: Ghidra reports it as not versioned.
            state["hijacked"] = True
        if repository is None:
            # A local project has version control of its own; db.shared is about the server's.
            state.update(can_add=False, can_checkout=False, can_checkin=False, can_update=False)
            state.update(repository=None, server=None, connected=False)
            state["note"] = "this project is not a shared (Ghidra Server) project"
            return state
        info = repository.getServerInfo()
        connected = bool(repository.isConnected())
        state.update(
            repository=str(repository.getName()),
            server=None if info is None else f"{info.getServerName()}:{info.getPortNumber()}",
            connected=connected,
        )
        if not connected:
            # Offline Ghidra knows only its own checkouts: a versioned file without one looks private.
            state["note"] = "not connected to the Ghidra Server: this is what the local project knows"
        elif versioned:
            others = self._other_checkouts(domain_file, checked_out)
            if others:
                state["other_checkouts"] = others
        return state

    @staticmethod
    def _other_checkouts(domain_file: Any, checked_out: bool) -> list[str]:
        """Users (other projects included) that hold a checkout besides this one: the source of merges."""
        try:
            own = domain_file.getCheckoutStatus() if checked_out else None
            own_id = None if own is None else int(own.getCheckoutId())
            return sorted(
                {str(item.getUser()) for item in domain_file.getCheckouts() if int(item.getCheckoutId()) != own_id}
            )
        except Exception:
            return []

    def _status(self, **extra: Any) -> dict[str, Any]:
        repository = self._repository(required=False)
        state = self._run("status", lambda: self._state(repository))
        state.update(extra)
        return state

    def _refresh(self) -> None:
        """Versions and checkouts made from other projects arrive as server events; ask once to be current."""
        try:
            self._project_data().refresh(True)
        except Exception:
            pass

    def _forget_caches(self) -> None:
        """Decompiler output and the string table were built from the program as it was."""
        self._session.db.dispose()

    def _begin(self, operation: str) -> Any:
        """Checks shared by every call that changes something; returns the project's ``DomainFile``."""
        session = self._session
        session.check_mutation_access()
        if session.settings.read_only:
            raise MechaError(
                READ_ONLY,
                f"this server runs with --read-only: {operation} is not available",
                hint="db.shared.status() still works. Report what you would do instead of doing it.",
            )
        if session.backend.capabilities.gui:
            raise MechaError(
                GUI_UNSUPPORTED,
                f"{operation} is not done from the AI side in the GUI backend: the program belongs to the user's Ghidra",
                hint="Ask the user to use Ghidra's own version-control actions (right-click the file in the project window).",
            )
        if session.in_write_section or session.backend.open_transaction(session.handle) is not None:
            raise MechaError(
                OPEN_TRANSACTION,
                f"{operation} is not possible while a transaction is open",
                hint="Call it after db.write(...) has returned; a leaked transaction is discarded with db.rollback_open_transaction().",
            )
        self._repository(required=True)
        self._refresh()
        session.check_cancelled()
        return self._file()

    def _require_saved(self, operation: str, *, read_only_view: bool = False) -> None:
        if not self._session.handle.program.isChanged():
            return
        if read_only_view:
            raise MechaError(
                UNSAVED_CHANGES, f"{operation} would discard unsaved changes of this program", hint=_READ_ONLY_VIEW_HINT
            )
        raise MechaError(
            UNSAVED_CHANGES,
            f"{operation} needs the program saved: it has unsaved changes",
            hint="Call db.save() first, then this call again.",
        )

    def _run(self, operation: str, action: Callable[[], Any]) -> Any:
        try:
            return action()
        except MechaError:
            raise
        except Exception as exc:
            self._session.check_cancelled()
            raise _failure(operation, exc) from exc

    def _reopen(
        self, operation: str, between: Callable[[], Any] | None = None, *, already_changed: bool = False
    ) -> None:
        """Release our consumer, run ``between``, then open the program again.

        Another consumer can keep the original Program alive. Refresh
        ``program``, ``flat`` and ``db`` even if Ghidra returns the same object.
        """
        session = self._session
        handle = session.handle
        self._forget_caches()
        with handle.reopening(session.backend) as target:
            # Release can itself destroy unsaved edits. Once it starts, finish the
            # operation and restore the binding even if cancellation arrives.
            # A granted checkout has already crossed that boundary.
            if not already_changed:
                session.check_commit_allowed()
            handle.program.release(handle.consumer)
            try:
                if between is not None:
                    self._run(operation, between)
            finally:
                try:
                    # Never cancellable: a session left without a program is worse than a late timeout.
                    program, version = open_domain_program(handle.domain_file, handle.consumer, _dummy_monitor())
                except Exception as exc:
                    # Calls admitted during reopening must not run on the released object.
                    session.workspace._forget(session)
                    raise MechaError(
                        "REOPEN_FAILED",
                        f"{session.name} could not be opened again after {operation}: {_java_message(exc)}",
                        hint="Call open_program again.",
                    ) from exc
                try:
                    # While the previous version was closed, another project
                    # could rename a different file to this path.
                    target.require_identity(program.getDomainFile())
                    target.require_identity(handle.domain_file)
                except BaseException:
                    try:
                        program.release(handle.consumer)
                    finally:
                        session.workspace._forget(session)
                    raise
                handle.program = program
                handle.view_version = version
                if operation == "update":
                    session._record_change("update", f"Opened read-only version {version}")
                namespace = session.namespace
                namespace["program"] = namespace["currentProgram"] = program
                namespace["flat"] = session.backend.flat_api(handle, session.monitor)

    def _undo_checkout(self, domain_file: Any, keep: bool) -> None:
        def undo() -> None:
            try:
                domain_file.undoCheckout(keep)
            except Exception:
                # The session remains bound during reopening. Only the old
                # Program can tell us whether our release closed it.
                handle = self._session.handle
                try:
                    discarded = handle.unsaved(self._session.backend) and handle.program.isClosed()
                except Exception:
                    discarded = False  # Preserve the original refusal if closure is unknown.
                if discarded:
                    self._session._record_change("discard", "Discarded unsaved edits before undo_checkout failed")
                raise
            # Record the effect before reopening. A late cancellation can hide the
            # return value of the snippet, but the checkout was actually given up.
            self._session._record_change("undo_checkout", f"Released checkout (keep={keep})")

        self._reopen("undo_checkout", undo)

    def __repr__(self) -> str:
        return "<db.shared: status(), add(comment), checkout(), checkin(comment), update(), undo_checkout()>"

    # ------------------------------------------------------------------ API

    def status(self) -> dict:
        """Version-control state of this program in the Ghidra Server project: checked out or not, its version and the latest one, and what is allowed next.

        Keys: versioned, checked_out, exclusive, version, latest_version, modified_since_checkout (saved changes
        not checked in yet), unsaved, can_add, can_checkout, can_checkin, can_update, repository, server,
        connected, and other_checkouts when someone else holds one.
        """
        self._session.check_cancelled()
        repository = self._repository(required=False)
        if repository is not None and repository.isConnected():
            self._refresh()
        return self._run("status", lambda: self._state(repository))

    def add(self, comment: str) -> dict:
        """Add a private project file to version control on the Ghidra Server as version 1.

        Check checked_out if another consumer holds the program open.
        """
        domain_file = self._begin("add")
        text = (comment or "").strip()
        if not text:
            raise MechaError("BAD_ARGUMENT", "add needs a comment for the first version")
        if domain_file.isVersioned():
            return self._status(note="already under version control; nothing was added")
        if not domain_file.canAddToRepository():
            raise MechaError(
                "ADD_REFUSED",
                f"{self._session.name} cannot be added to version control",
                hint="db.shared.status() shows why: a hijacked file shadows a repository file of the same name, or the project is read-only.",
            )
        self._require_saved("add")
        monitor = self._monitor()

        def add_version() -> None:
            domain_file.addToVersionControl(text, False, monitor)
            self._session._record_change("add", "Added to version control as version 1")

        # Ghidra would keep an open file checked out exclusively; closed, the add ends with the file free for everyone.
        self._reopen("add", add_version)
        return self._status()

    def checkout(self, exclusive: bool = False) -> dict:
        """Check this program out of the Ghidra Server project so it can be edited and saved; exclusive=True keeps others from checking it out, which avoids merges."""
        domain_file = self._begin("checkout")
        if not domain_file.isVersioned():
            raise MechaError(
                NOT_VERSIONED,
                f"{self._session.name} is not under version control",
                hint="A private file can be edited and saved as it is; db.shared.add(comment) shares it.",
            )
        if domain_file.isCheckedOut():
            note = "already checked out"
            if exclusive and not domain_file.isCheckedOutExclusive():
                note += " (not exclusively; undo_checkout() and checkout(exclusive=True) to change that)"
            return self._status(note=note)
        self._require_saved("checkout", read_only_view=True)
        self._session.check_commit_allowed()
        granted = self._run("checkout", lambda: domain_file.checkout(bool(exclusive), self._monitor()))
        if not granted:
            raise MechaError(
                CHECKOUT_REFUSED,
                "the server refused the exclusive checkout: someone else has the file checked out",
                hint="db.shared.status() lists other_checkouts. checkout() without exclusive works, but then a "
                "check-in after theirs needs a merge, which headless Ghidra cannot do.",
            )
        self._session._record_change("checkout", f"Acquired checkout (exclusive={bool(exclusive)})")
        self._reopen("checkout", already_changed=True)
        return self._status()

    def checkin(self, comment: str, *, keep_checked_out: bool = True) -> dict:
        """Check in (commit) the saved program to the Ghidra Server as a new version.

        keep_checked_out=False requests release. Check the returned checked_out field:
        Ghidra keeps the checkout when another consumer holds the program open.
        """
        domain_file = self._begin("checkin")
        text = (comment or "").strip()
        if not text:
            raise MechaError("BAD_ARGUMENT", "checkin needs a comment describing the change")
        if not domain_file.isVersioned():
            raise MechaError(
                NOT_VERSIONED,
                f"{self._session.name} is not under version control",
                hint="db.shared.add(comment) creates its first version.",
            )
        if not domain_file.isCheckedOut():
            raise MechaError(
                NOT_CHECKED_OUT,
                f"{self._session.name} is not checked out, so there is nothing to check in",
                hint="db.shared.checkout() first, then edit, db.save() and check in.",
            )
        self._require_saved("checkin")
        if not domain_file.modifiedSinceCheckout():
            note = "nothing was saved since the checkout; no version was created"
            if not keep_checked_out:
                self._undo_checkout(domain_file, False)
                note += "; the checkout was given up"
            return self._status(note=note)
        if domain_file.canMerge():
            raise MechaError(
                MERGE_REQUIRED,
                f"version {int(domain_file.getLatestVersion())} was checked in by someone else after this checkout "
                f"of version {int(domain_file.getVersion())}; the check-in needs a merge",
                hint=_MERGE_HINT,
            )
        monitor = self._monitor()
        # A headless check-in can only commit against the current checkout.
        # The repository's latest version may already have advanced by the
        # time we reopen, so derive the committed version from that checkout.
        new_version = int(domain_file.getVersion()) + 1

        def checkin_version() -> None:
            domain_file.checkin(_checkin_handler(text, keep_checked_out), monitor)
            # A version was committed even if the checkout state cannot be read.
            try:
                checked_out = str(bool(domain_file.isCheckedOut()))
            except Exception:
                checked_out = "unknown"
            self._session._record_change(
                "checkin",
                f"Checked in version {new_version} "
                f"(requested keep_checked_out={keep_checked_out}, checked_out={checked_out})",
            )

        if keep_checked_out:
            self._session.check_commit_allowed()
            self._run("checkin", checkin_version)
            self._forget_caches()  # Ghidra restored the open program from the new version
        else:
            # Ghidra silently keeps the checkout of a file that is open.
            self._reopen("checkin", checkin_version)
        state = self._status()
        if not keep_checked_out and state["checked_out"]:
            state["note"] = f"Checked in version {new_version}, but Ghidra kept the checkout. Check other consumers."
        return state

    def update(self) -> dict:
        """Update this program to the latest version on the Ghidra Server (pull what others checked in)."""
        domain_file = self._begin("update")
        if not domain_file.isVersioned():
            raise MechaError(
                NOT_VERSIONED,
                f"{self._session.name} is not under version control",
                hint="db.shared.add(comment) shares it.",
            )
        if not domain_file.isCheckedOut():
            if self._session.handle.view_version == int(domain_file.getLatestVersion()):
                return self._status(note="already at the latest version")
            self._require_saved("update", read_only_view=True)
            self._reopen("update")
            return self._status()
        if not domain_file.canMerge():
            return self._status(note="already at the latest version")
        self._require_saved("update")
        if domain_file.modifiedSinceCheckout():
            raise MechaError(
                MERGE_REQUIRED,
                f"this checkout of version {int(domain_file.getVersion())} has saved changes and the server is at "
                f"version {int(domain_file.getLatestVersion())}; following it needs a merge",
                hint=_MERGE_HINT,
            )
        self._session.check_commit_allowed()
        self._run("update", lambda: domain_file.merge(True, self._monitor()))
        try:
            description = f"Updated checkout to version {int(domain_file.getVersion())}"
        except Exception:
            description = "Updated checkout"
        self._session._record_change("update", description)
        self._forget_caches()  # the open program now shows the newer version
        return self._status()

    def undo_checkout(self, *, keep: bool = False) -> dict:
        """Undo the checkout: discard everything changed since it and return to the latest server version; keep=True leaves the saved state in the project as '<name>.keep'."""
        domain_file = self._begin("undo_checkout")
        if not (domain_file.isVersioned() and domain_file.isCheckedOut()):
            return self._status(note="not checked out; nothing to undo")
        if not keep:
            self._undo_checkout(domain_file, False)
            return self._status()
        self._require_saved("undo_checkout(keep=True)")
        folder = domain_file.getParent()
        before = {str(item.getName()) for item in folder.getFiles()}
        digest = domain_file.getMetadata().get("Executable SHA256")
        self._undo_checkout(domain_file, True)
        kept = _kept_copy(folder, self._session.name, before, digest)
        if kept is None:
            return self._status(note="The checkout was released, but the saved copy could not be identified.")
        return self._status(kept=[kept])


__all__ = ["Shared"]
