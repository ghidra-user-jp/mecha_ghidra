"""Program visibility, default selection and ownership within a single workspace.

The workspace holds its lock for every operation here. This module only reads
session state and updates leases. No backend I/O, job waits or namespace disposal
may run while changing a binding.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from weakref import WeakKeyDictionary, WeakValueDictionary

from mecha_ghidra.errors import BUSY, PROGRAM_NOT_OPEN, STARTUP_PENDING, MechaError
from mecha_ghidra.runtime.jobs import ClientLease, Job

if TYPE_CHECKING:
    from mecha_ghidra.runtime.session import ProgramSession

Owner = str | ClientLease
# A cookie-less HTTP client may never return to claim its first listing.
MAX_LISTED_DEFAULTS = 128


@dataclass(frozen=True, slots=True)
class ProgramBinding:
    """One acquisition of a program, including when another client keeps the session alive."""

    session: ProgramSession
    owner: Owner | None
    token: object | None


@dataclass(frozen=True, slots=True)
class _PendingGrant:
    job: Job
    token: object = field(default_factory=object)


@dataclass(eq=False, slots=True)
class _Lease:
    """Stable binding identity, with the last successful explicit open on this lease."""

    grant: object | None = None
    requested: float = -1.0
    startup_default: bool = False


@dataclass(slots=True)
class _StartupProgram:
    requested: float
    declined: set[Owner] = field(default_factory=set)


class ProgramLeases:
    """An open is visible by name during analysis, but becomes a default only on success."""

    def __init__(self, sessions: Mapping[str, ProgramSession]):
        self._sessions = sessions
        self.current: str | None = None
        self._clients: WeakValueDictionary[str, ClientLease] = WeakValueDictionary()
        self.by_owner: dict[Owner, dict[str, _Lease]] = {}
        self._preopened: dict[str, _StartupProgram] = {}
        # A first listing during startup is a choice, not a grant. It must
        # neither keep a program open nor count as a co-owner on discard.
        self._listed_defaults: dict[Owner, str] = {}
        # An already waiting implicit execution must not follow the next
        # startup default after a close, even if list_programs noticed it first.
        self._startup_closed_at: WeakKeyDictionary[ClientLease, float] = WeakKeyDictionary()
        # Admission precedes dispatch, JVM attachment and analysis. Each can
        # reorder the calls. Newer successes can go straight to the end of the
        # lease order, but older ones also matter when the current lease closes.
        self._selected_at: dict[Owner | None, float] = {}
        # New acquisitions are visible by name during analysis. Their token
        # identifies just the grants to revoke if the open doesn't finish.
        self._provisional: dict[str, _PendingGrant] = {}

    def clear(self) -> None:
        self.by_owner.clear()
        self._clients.clear()
        self._preopened.clear()
        self._listed_defaults.clear()
        self._startup_closed_at.clear()
        self._provisional.clear()
        self._selected_at.clear()
        self.current = None

    def client(self, lease_id: str) -> ClientLease:
        """Keep reconnects in the same namespace until an explicit release."""
        client = self._clients.get(lease_id)
        if client is None:
            client = self._clients[lease_id] = ClientLease(lease_id)
        return client

    def disconnect(self, owner: str) -> Owner:
        """Retire this generation before waiting for any outstanding work."""
        client = self._clients.pop(owner, None)
        if client is not None:
            client.retired = True
            self._startup_closed_at.pop(client, None)
        departed = client or owner
        self._listed_defaults.pop(departed, None)
        for startup in self._preopened.values():
            startup.declined.discard(departed)
        return departed

    def detach_client(self, owner: Owner) -> tuple[list[ProgramSession], list[ProgramBinding]]:
        """Separate startup programs that stay open from those needing a normal close."""
        startup, bindings = [], []
        for key, token in list(self.by_owner.get(owner, {}).items()):
            session = self._sessions[key]
            if key in self._preopened:
                del self.by_owner[owner][key]
                startup.append(session)
            else:
                bindings.append(ProgramBinding(session, owner, token))
        if not self.by_owner.get(owner):
            self._drop_owner(owner)
        return startup, bindings

    def drop_disconnected(self, binding: ProgramBinding) -> bool:
        """Release only the disconnected generation's binding, even after a failed save."""
        key, owner = binding.session.key, binding.owner
        held = self.by_owner.get(owner)
        if not held or held.get(key) is not binding.token:
            return False
        del held[key]
        if not held:
            self._drop_owner(owner)
        if self.current == key:
            self._reselect()
        return True

    def visible_keys(self, owner: Owner | None) -> list[str]:
        if owner is None:
            return list(self._sessions)
        if owner in self.by_owner:
            return list(self.by_owner[owner])
        return [key for key, startup in self._preopened.items() if owner not in startup.declined]

    def _initial_leases(self, owner: Owner) -> dict[str, _Lease]:
        """Snapshot --open programs, including any still awaiting analysis."""
        held = {}
        listed = self._listed_defaults.pop(owner, None)
        for key, startup in self._preopened.items():
            if owner not in startup.declined and not self._sessions[key].closing:
                pending = self._provisional.get(key)
                held[key] = _Lease(
                    pending.token if pending and pending.job.owner is None else None, startup_default=key == listed
                )
        return held

    def _offer_startup(self, key: str, grant: object | None = None) -> None:
        """Make an arriving or restored --open visible without changing an existing default."""
        startup = self._preopened[key]
        for owner, held in self.by_owner.items():
            if isinstance(owner, ClientLease) and owner.retired:
                continue
            if key not in held and owner not in startup.declined:
                held[key] = _Lease(grant)

    def _drop_owner(self, owner: Owner) -> None:
        self.by_owner.pop(owner, None)
        self._selected_at.pop(owner, None)

    def _remove_lease(self, owner: Owner, key: str) -> None:
        lease = self.by_owner[owner].pop(key, None)
        if isinstance(owner, ClientLease) and lease and lease.startup_default:
            self._startup_closed_at[owner] = time.monotonic()

    def current_for(self, owner: Owner | None, *, remember: bool = False) -> str | None:
        if owner is None:
            return self.current
        # Explicit requests take precedence once they have succeeded.
        for key, lease in reversed(self.by_owner.get(owner, {}).items()):
            if lease.requested >= 0:
                return key
        return self._startup_default(owner, remember=remember)

    def listed_current(self, owner: Owner | None, shown: Mapping[str, ProgramSession], *, opening: bool) -> str | None:
        """Only commit a choice if this exact session is in the successful reply."""
        current = self.current_for(owner)
        if current is None or current not in shown or shown[current] is not self._sessions.get(current):
            return None
        if isinstance(owner, ClientLease) and owner.retired:
            return None
        if owner is None or owner in self._listed_defaults:
            return current
        held = self.by_owner.get(owner)
        if held is not None:
            if held[current].requested < 0:
                held[current].startup_default = True
            return current
        if opening or any(grant.job.owner is None for grant in self._provisional.values()):
            # Never evict a choice already shown to another client. At capacity
            # the new client can still select a program explicitly.
            if len(self._listed_defaults) >= MAX_LISTED_DEFAULTS:
                return None
            self._listed_defaults[owner] = current
        return current

    def _startup_default(self, owner: Owner | None = None, *, remember: bool = False) -> str | None:
        """Keep an established choice on its lease. Rank unused programs by request, not completion."""
        held = self.by_owner.get(owner)
        if held is None and owner in self._listed_defaults:
            return self._listed_defaults[owner]
        if held:
            for key, lease in held.items():
                if lease.startup_default:
                    return key
        for key, startup in reversed(self._preopened.items()):
            if owner in startup.declined or (held is not None and key not in held):
                continue
            pending = self._provisional.get(key)
            if not pending or pending.job.owner is not None:
                if remember and held is not None:
                    held[key].startup_default = True
                return key
        return None

    def _reselect(self) -> None:
        """Choose a successful acquisition, never a failed open or an unclaimed recovery session."""
        self.current = self._startup_default()
        latest = self._preopened[self.current].requested if self.current is not None else -1.0
        for owner, held in self.by_owner.items():
            key = self.current_for(owner)
            if key is not None and held[key].requested > latest:
                self.current, latest = key, held[key].requested
        # A pending open can be newer than this fallback but older than the
        # program just closed. Compare it with the remaining successes only.
        if self.current is None:
            self._selected_at.pop(None, None)
        else:
            self._selected_at[None] = latest

    @staticmethod
    def require_active(owner: Owner | None) -> None:
        if isinstance(owner, ClientLease) and owner.retired:
            raise MechaError(PROGRAM_NOT_OPEN, "This client has released its programs. Open the program again.")

    def check_binding(self, binding: ProgramBinding) -> None:
        """A release and re-open must invalidate pending calls."""
        session = binding.session
        if self._sessions.get(session.key) is not session or (
            binding.owner is not None and self.by_owner.get(binding.owner, {}).get(session.key) is not binding.token
        ):
            raise MechaError(PROGRAM_NOT_OPEN, "The program lease was closed while waiting.")
        if session.closing:
            raise MechaError(BUSY, f"{session.name} is closing")

    def select(
        self,
        program: str | None,
        owner: Owner | None = None,
        *,
        opening: Iterable[Job],
        startup_only: bool = False,
        startup_requested_at: float | None = None,
    ) -> ProgramBinding:
        self.require_active(owner)
        if (
            startup_only
            and program is None
            and isinstance(owner, ClientLease)
            and startup_requested_at is not None
            and self._startup_closed_at.get(owner, -1) >= startup_requested_at
        ):
            raise MechaError(
                PROGRAM_NOT_OPEN,
                "The startup program selected while waiting was closed.",
                hint="Check list_programs and specify the intended program explicitly.",
            )
        # Reuse the existing key index for a default or an exact path. Only
        # new clients and name resolution need to enumerate visible programs.
        visible = self._sessions if owner is None else self.by_owner.get(owner)
        if visible is None:
            visible = dict.fromkeys(self.visible_keys(owner))
        if not visible:
            raise MechaError(
                PROGRAM_NOT_OPEN,
                "no program is open",
                hint="Call open_program(path) first; list_programs shows the project's files.",
            )
        if program is None:
            current = self._startup_default(owner) if startup_only else self.current_for(owner)
            if current not in visible:
                raise MechaError(
                    PROGRAM_NOT_OPEN,
                    "no program has finished opening",
                    hint="Wait for open_program to succeed, or open the desired program again.",
                )
            session = self._sessions[current]
        else:
            # Resolve against all visible programs first. Filtering by startup
            # before matching could redirect an ambiguous name to just one file.
            if program in visible:
                session = self._sessions[program]
            else:
                session = self._match(program, {key: self._sessions[key] for key in visible})
            # A second --open may still be resolving a path or an import
            # alias. Full paths and known ambiguities need no further lookup.
            if "/" not in program and "\\" not in program and any(not job.done.is_set() for job in opening):
                raise MechaError(
                    STARTUP_PENDING,
                    "Startup program names are still being resolved.",
                    hint="Specify the full project path or wait for startup to finish.",
                )
            if startup_only:
                startup = self._preopened.get(session.key)
                if startup is None or owner in startup.declined:
                    raise MechaError(PROGRAM_NOT_OPEN, f"{session.key} was not opened at startup")
        if session.closing:
            raise MechaError(BUSY, f"{session.name} is closing")
        if owner is not None and owner not in self.by_owner:
            self.by_owner[owner] = self._initial_leases(owner)
        token = self.by_owner[owner][session.key] if owner is not None else None
        if token is not None:
            if program is None and (startup_only or token.requested < 0):
                # Other calls waiting for startup must use this same lease,
                # even when a manual open has since selected a different file.
                token.startup_default = True
            elif program is not None:
                self.current_for(owner, remember=True)
        return ProgramBinding(session, owner, token)

    @staticmethod
    def _match(program: str, sessions: dict[str, ProgramSession]) -> ProgramSession:
        wanted = program.strip()
        if "/" in wanted or "\\" in wanted:
            exact = sessions.get("/" + wanted.replace("\\", "/").lstrip("/"))
            if exact is not None:
                return exact
        else:
            matches = [s for s in sessions.values() if s.name == wanted]
            if not matches:
                matches = [s for s in sessions.values() if s.name.casefold() == wanted.casefold()]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise MechaError(
                    "AMBIGUOUS_PROGRAM",
                    f"Multiple open programs match {program!r}.",
                    hint="Specify the full project path.",
                    details={"candidates": sorted(session.key for session in matches)},
                )
        raise MechaError(
            PROGRAM_NOT_OPEN,
            f"no open program matches {program!r}",
            hint="Open programs: " + ", ".join(sessions) + ". Use open_program for anything else.",
        )

    def begin_open(self, key: str, job: Job) -> None:
        """Publish provisional grants without replacing a lease already held."""
        if job.owner is not None:
            held = self.by_owner.get(job.owner)
            if held is None:
                held = self._initial_leases(job.owner)
            if key not in held:
                grant = self._provisional[key] = _PendingGrant(job)
                held = {key: _Lease(grant.token), **held}
            self.by_owner[job.owner] = held
        elif key not in self._preopened:
            grant = self._provisional[key] = _PendingGrant(job)
            self._preopened[key] = _StartupProgram(job.last_requested)
            self._offer_startup(key, grant.token)

    def complete_open(self, key: str, job: Job) -> bool:
        """Promote the successful grant and report whether it is now the owner's default."""
        pending = self._provisional.get(key)
        if pending and pending.job is job:
            del self._provisional[key]
            if job.owner is not None and key in self._preopened:
                self._preopened[key].declined.discard(job.owner)
        if job.owner is None:
            # A full project path and a short name can resolve to one program.
            # Rank by the latest successful request, even for a late first thread.
            startup = self._preopened[key]
            startup.requested = max(startup.requested, job.last_requested)
            self._preopened = dict(sorted(self._preopened.items(), key=lambda item: item[1].requested))
        if self.current is None or job.last_requested >= self._selected_at.get(None, -1):
            self.current = key
            self._selected_at[None] = job.last_requested
        if job.owner is not None:
            held = self.by_owner.get(job.owner)
            if held and key in held and job.created >= held[key].requested:
                held[key].requested = job.created
                if job.created >= self._selected_at.get(job.owner, -1):
                    held[key] = held.pop(key)
                    self._selected_at[job.owner] = job.created
                else:
                    self.by_owner[job.owner] = dict(sorted(held.items(), key=lambda item: item[1].requested))
        return self.current_for(job.owner) == key

    def pending_job(self, key: str) -> Job | None:
        pending = self._provisional.get(key)
        return pending.job if pending else None

    def fail_open(self, session: ProgramSession, job: Job) -> _PendingGrant | None:
        """Keep a failed grant until cleanup only if no other owner can claim the session."""
        key = session.key
        pending = self._provisional.get(key)
        if not pending or pending.job is not job:
            return None
        if (
            session.current_job is not job
            or (job.owner is not None and key in self._preopened)
            or any(key in held and held[key].grant is not pending.token for held in self.by_owner.values())
        ):
            self.revoke_grant(key, pending)
            return None
        return pending

    def revoke_grant(self, key: str, pending: _PendingGrant) -> None:
        """Only remove leases issued for this failed attempt."""
        if self._provisional.get(key) is not pending:
            return
        del self._provisional[key]
        if pending.job.owner is None:
            self._preopened.pop(key, None)
        for owner, held in list(self.by_owner.items()):
            if key in held and held[key].grant is pending.token:
                del held[key]
                if not held:
                    self._drop_owner(owner)

    def forget(self, key: str) -> None:
        self._preopened.pop(key, None)
        for owner, listed in list(self._listed_defaults.items()):
            if listed == key:
                del self._listed_defaults[owner]
                if isinstance(owner, ClientLease):
                    self._startup_closed_at[owner] = time.monotonic()
        self._provisional.pop(key, None)
        for owner, held in list(self.by_owner.items()):
            self._remove_lease(owner, key)
            if not held:
                self._drop_owner(owner)
        if self.current == key:
            self._reselect()

    def restore_startup(self, key: str) -> None:
        # A client arriving during a failed last close skipped this program in _initial_leases.
        if key in self._preopened:
            self._offer_startup(key)

    def shared(self, key: str, owner: Owner | None) -> bool:
        return owner is not None and any(key in held for other, held in self.by_owner.items() if other != owner)

    def release(self, session: ProgramSession, owner: Owner) -> str | None:
        """Drop a shared lease and return this client's next default."""
        key = session.key
        held = self.by_owner.get(owner)
        if not held or key not in held or self._sessions.get(key) is not session:
            raise MechaError(PROGRAM_NOT_OPEN, f"{session.name} was closed")
        self._remove_lease(owner, key)
        if key in self._preopened and not (isinstance(owner, ClientLease) and owner.retired):
            self._preopened[key].declined.add(owner)
        current = self.current_for(owner, remember=True)
        if not held:
            self._drop_owner(owner)
        return current
