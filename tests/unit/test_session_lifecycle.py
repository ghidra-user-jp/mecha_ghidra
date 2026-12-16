"""The session and operation a caller sees must match what actually committed."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from mecha_ghidra.errors import ExecutionInterrupted, MechaError
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import Job
from mecha_ghidra.runtime.operations import OperationLog
from tests.fakes import wait_until
from tests.unit.test_workspace import open_program


def acquire(workspace, path, owner="me"):
    job = workspace.start_open(OpenSpec(path, analyze=False), Job("open_program", path, owner=owner))
    assert job.done.wait(5) and job.result["status"] == "ok", job.result
    return workspace.resolve(path, owner)


def test_cancel_during_lookup_does_not_retarget_the_next_execute(workspace, backend, monkeypatch):
    acquire(workspace, "/a")
    b = acquire(workspace, "/b")
    job = Job("open_program", "/a", owner="me")
    locate = backend.locate

    def cancel(spec, **kwargs):
        key = locate(spec, **kwargs)
        assert job.cancel()
        return key

    monkeypatch.setattr(backend, "locate", cancel)
    assert workspace.start_open(OpenSpec("/a"), job).done.wait(5)
    assert job.result["status"] == "cancelled"
    assert workspace.resolve(None, "me") is workspace.resolve(None) is b


@pytest.mark.parametrize("existing", [False, True])
def test_target_record_failure_does_not_publish_an_open(workspace, backend, existing):
    if existing:
        acquire(workspace, "/a")
    b = acquire(workspace, "/b")
    log = OperationLog(None)
    try:
        job = Job("open_program", "/a", owner="me", journal=log)
        assert log.reserve(job.id, job.kind, "fingerprint", "/a")
        log._connection().execute(
            "CREATE TRIGGER fail BEFORE UPDATE OF target ON operations BEGIN SELECT RAISE(ABORT, 'full'); END"
        )
        assert workspace.start_open(OpenSpec("/a"), job).done.wait(5)
        assert job.result["status"] == "error"
        assert workspace.resolve(None, "me") is b
        assert ("/a" in workspace.sessions) == existing
        assert backend.files["/a"].closed != existing
    finally:
        log.close()


def test_initial_analysis_cannot_be_overtaken_during_journal_write(workspace, monkeypatch):
    entered, resume = threading.Event(), threading.Event()
    job = Job("open_program", "/a", owner="me")

    def record(_):
        entered.set()
        assert resume.wait(5)

    monkeypatch.setattr(job, "set_program", record)
    workspace.start_open(OpenSpec("/a", analyze=True), job)
    try:
        assert entered.wait(5)
        with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
            workspace.select("/a", "me")
    finally:
        resume.set()
    assert job.done.wait(5) and job.result["analysis"] == "completed" and job.result["analyzed"]


def test_removal_during_rebind_never_leaves_a_dangling_lease(workspace, monkeypatch):
    a = acquire(workspace, "/a")
    b = acquire(workspace, "/b")
    job = Job("open_program", "/a", owner="me")
    monkeypatch.setattr(job, "set_program", lambda key: workspace._forget(a))
    assert workspace.start_open(OpenSpec("/a"), job).done.wait(5)
    assert job.result["error"]["type"] == "PROGRAM_NOT_OPEN"
    assert workspace.list("me")["current"] == b.key
    assert workspace.resolve(None, "me") is b


def test_list_reselects_the_default_when_a_tab_was_closed(workspace):
    a = acquire(workspace, "/a")
    acquire(workspace, "/b").program.closed = True
    listing = workspace.list("me")
    assert listing["current"] == a.key
    assert listing["programs"][0]["current"] is True


def test_late_preopen_is_visible_and_does_not_replace_the_default(workspace):
    open_program(workspace, "/early")
    early = workspace.resolve(None, "a")
    open_program(workspace, "/late")
    assert workspace.resolve(None, "a") is early
    assert workspace.resolve("/late", "a") is workspace.resolve("/late", "b")
    for key in ("/early", "/late"):
        assert workspace.close(key, False, "a")["released"]
    assert "a" not in workspace._leases.by_owner and not workspace.visible_keys("a")
    assert workspace.visible_keys("b") == ["/early", "/late"]


def test_retired_owner_cannot_publish_late_open_or_close_reconnected_client(workspace, monkeypatch):
    owner = workspace.client("client")
    first = acquire(workspace, "/a", owner)
    entered, resume = threading.Event(), threading.Event()
    job = workspace.jobs.create("open_program", "/b")
    job.owner = owner

    def hold(_):
        entered.set()
        assert resume.wait(5)

    monkeypatch.setattr(job, "set_program", hold)
    workspace.start_open(OpenSpec("/b"), job)
    try:
        assert entered.wait(5)
        workspace.release_client("client")
        new = workspace.client("client")
        assert new is not owner
        with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
            workspace.select("/a", new)
    finally:
        resume.set()
    assert job.done.wait(5)
    assert job.result["error"]["type"] == "PROGRAM_NOT_OPEN"
    current = acquire(workspace, "/b", new)
    assert wait_until(lambda: first.closed and owner not in workspace._leases.by_owner)
    assert workspace.resolve(None, new) is current


def test_worker_slot_acquired_at_deadline_is_released_without_dispatch(workspace, session, monkeypatch):
    from types import SimpleNamespace

    from mecha_ghidra.runtime import session as runtime

    binding = workspace.select(None)
    job = workspace.jobs.create("execute", session.key)
    # Model a thread resuming just as the slot becomes available at the deadline.
    clock = SimpleNamespace(monotonic=lambda: 2.0 if session._busy.locked() else 1.0)
    monkeypatch.setattr(runtime, "time", clock)
    assert not workspace.submit_owned(binding, job, lambda _: {"status": "ok"}, deadline=2.0)
    assert not job.dispatched.is_set() and not session._busy.locked()


def test_worker_revalidates_if_handle_changed_after_selection(workspace, session, backend):
    binding = workspace.select(None)
    workspace.validate(binding)
    backend.files[session.key].closed = True
    job = workspace.jobs.create("execute", session.key)
    assert workspace.submit_owned(binding, job, session.execute("program.closed", timeout=5, max_output_chars=256))
    assert job.done.wait(5) and job.result["error"]["type"] == "PROGRAM_NOT_OPEN"
    assert session.key not in workspace.sessions


def test_forget_waits_for_borrower_and_never_removes_replacement(workspace, session):
    open_program(workspace, "/peer")
    old = workspace.resolve("/peer")
    entered, resume = threading.Event(), threading.Event()
    session.namespace.update(entered=entered, resume=resume)
    job = workspace.jobs.create("execute", session.key)
    code = "peer = programs['/peer']\nentered.set()\nresume.wait(5)"
    assert session.submit(job, session.execute(code, timeout=7, max_output_chars=256), wait=3)
    try:
        assert entered.wait(3)
        workspace._forget(old)
        assert old._thread.is_alive()
        open_program(workspace, "/peer")
        new = workspace.resolve("/peer")
        workspace._forget(old)
        assert workspace.resolve("/peer") is new and new is not old
    finally:
        resume.set()
    assert job.done.wait(5) and wait_until(lambda: not old._thread.is_alive())


def test_explicit_analysis_has_the_same_write_guards_as_edits(run, session, backend):
    session.settings = replace(session.settings, read_only=True)
    assert run("db.analyze(force=True)")["error"]["type"] == "READ_ONLY"
    session.settings = replace(session.settings, read_only=False)
    backend.leaked = {"description": "manual"}
    assert run("db.analyze(force=True)")["error"]["type"] == "OPEN_TRANSACTION"
    backend.leaked = None
    assert run("db.write('batch', lambda: db.analyze(force=True))")["error"]["type"] == "WRITE_SECTION"
    assert "changes" not in run("db.analyze()")
    assert run("db.analyze(force=True)")["changes"][0]["kind"] == "analyze"


@pytest.mark.parametrize(
    "action, effect", [("write('change', lambda: None)", "write"), ("analyze()", "analyze"), ("save()", "save")]
)
def test_commit_is_reported_after_an_event_write_failure(workspace, session, action, effect):
    open_program(workspace, "/peer", analyze=False)
    peer = workspace.resolve("/peer")
    peer.program.changed = effect == "save"
    log = OperationLog(None)
    try:
        job = Job("execute", session.key, journal=log)
        log.reserve(job.id, job.kind, "fingerprint", session.key)
        log._connection().execute("CREATE TRIGGER fail BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'full'); END")
        run = session.execute("programs['/peer']." + action, timeout=5, max_output_chars=256)
        assert session.submit(job, run, wait=2) and job.done.wait(5)
        result = job.result
        assert result["status"] == "ok" and result["journal_error"]
        if effect == "save":
            assert not peer.program.changed and peer.program.saved
        else:
            assert result["changes"][0]["kind"] == effect
            assert result["unsaved"] and result["modified"] and result["peer_unsaved"] == {peer.key: True}
        assert result["effects"] == [{"program": peer.key, "kind": effect, "count": 1}]
        receipt = log.receipt(job.id, offset=0)
        assert receipt["journal_error"] and receipt["events"] == [] and receipt["effects"] == result["effects"]
    finally:
        log.close()


def test_lookup_and_unchanged_card_are_each_built_once(workspace, backend, monkeypatch):
    from unittest.mock import Mock

    for name in ("locate", "describe"):
        monkeypatch.setattr(backend, name, Mock(wraps=getattr(backend, name)))
    assert open_program(workspace, analyze=False).result["status"] == "ok"
    backend.locate.assert_called_once()
    backend.describe.assert_called_once()


def test_cancellation_during_analysis_preserves_previous_default(workspace, backend):
    a = acquire(workspace, "/a")
    previous = dict(workspace._leases._selected_at)
    backend.analysis_seconds = 30
    job = Job("open_program", "/slow", owner="me")
    workspace.start_open(OpenSpec("/slow"), job)
    assert wait_until(lambda: job.phase == "analyzing")
    try:
        assert workspace.resolve(None, "me") is a
        assert workspace.resolve("/slow", "me").current_job is job
    finally:
        job.cancel()
    assert job.done.wait(5) and job.result["status"] == "cancelled"
    assert workspace.resolve(None, "me") is workspace.resolve(None) is a
    assert workspace._leases._selected_at == previous


def test_earlier_open_finishing_late_does_not_change_selection(workspace, backend, monkeypatch):
    started, resume = threading.Event(), threading.Event()
    analyze = backend.analyze

    def wait_to_analyze(handle, monitor):
        started.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", wait_to_analyze)
    job = workspace.start_open(OpenSpec("/slow"), Job("open_program", "/slow", owner="me"))
    try:
        assert started.wait(5)
        b = acquire(workspace, "/b")
    finally:
        resume.set()
    assert job.done.wait(5) and job.result["analysis"] == "completed"
    assert not job.result["current"] and workspace.resolve(None, "me") is b


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("reopen", [False, True])
def test_close_falls_back_to_last_success_in_request_order(workspace, backend, monkeypatch, shared, reopen):
    if reopen:
        acquire(workspace, "/b")
    acquire(workspace, "/a")
    entered, resume = threading.Event(), threading.Event()
    analyze = backend.analyze

    def pause(handle, monitor):
        entered.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", pause)
    opening = workspace.start_open(OpenSpec("/b"), Job("open_program", None, owner="me"))
    try:
        assert entered.wait(5)
        c = acquire(workspace, "/c")
        if shared:
            acquire(workspace, "/c", "other")
    finally:
        resume.set()
    assert opening.done.wait(5) and opening.result["status"] == "ok"
    assert workspace.resolve(None, "me") is c
    assert workspace.close(None, False, "me")["current"] == "/b"
    assert workspace.resolve(None, "me").key == "/b"
    assert workspace.close(None, False, "me")["current"] == "/a"


@pytest.mark.parametrize("owner", [None, "client"])
def test_closed_request_does_not_suppress_an_earlier_open_still_in_flight(workspace, owner):
    acquire(workspace, "/a", owner)
    b = Job("open_program", None, owner=owner)
    acquire(workspace, "/c", owner)
    assert workspace.close(None, False, owner)["current"] == "/a"
    assert workspace.start_open(OpenSpec("/b"), b).done.wait(5)
    assert b.result["current"]
    assert workspace.resolve(None, owner) is workspace.resolve(None) is workspace.sessions["/b"]


def test_late_repeat_open_cannot_demote_a_newer_success_on_the_same_lease(workspace):
    early = Job("open_program", None, owner="me")
    acquire(workspace, "/a")
    acquire(workspace, "/b")
    acquire(workspace, "/c")
    assert workspace.start_open(OpenSpec("/b"), early).done.wait(5)
    assert early.result["status"] == "ok" and not early.result["current"]
    assert workspace.close(None, False, "me")["current"] == "/b"


@pytest.mark.parametrize("owner", [None, "client"])
def test_request_order_precedes_attaching_the_open_thread(workspace, backend, monkeypatch, owner):
    entered, resume = threading.Event(), threading.Event()

    def delay_first(name):
        if name == "mecha-open" and not entered.is_set():
            entered.set()
            assert resume.wait(5)

    monkeypatch.setattr(backend, "attach_thread", delay_first)
    earlier = workspace.start_open(OpenSpec("/earlier"), Job("open_program", None, owner=owner))
    try:
        assert entered.wait(5)
        later = workspace.start_open(OpenSpec("/later"), Job("open_program", None, owner=owner))
        assert later.done.wait(5) and later.result["current"]
    finally:
        resume.set()
    assert earlier.done.wait(5) and earlier.result["status"] == "ok" and not earlier.result["current"]
    assert workspace.resolve(None, "client") is workspace.resolve(None) is workspace.sessions["/later"]
    assert workspace._leases._selected_at[owner] == later.created


def test_coalesced_startup_keeps_the_last_request_order(workspace, backend, monkeypatch):
    entered, resume = threading.Event(), threading.Event()

    def delay_first(name):
        if name == "mecha-open" and not entered.is_set():
            entered.set()
            assert resume.wait(5)

    monkeypatch.setattr(backend, "attach_thread", delay_first)
    first = workspace.start_open(OpenSpec("/a"))
    try:
        assert entered.wait(5)
        assert open_program(workspace, "/b").result["status"] == "ok"
        assert workspace.resolve(None, "early").key == "/b"
        assert workspace.start_open(OpenSpec("/a")) is first
    finally:
        resume.set()
    assert first.done.wait(5) and first.result["current"]
    assert workspace.resolve(None, "new") is workspace.resolve(None) is workspace.sessions["/a"]
    assert workspace.resolve(None, "early").key == "/b"


def test_listing_during_startup_alias_is_non_owning_and_expires_on_release(workspace, backend, monkeypatch):
    for path in ("/a", "/b"):
        assert open_program(workspace, path, analyze=False).result["status"] == "ok"
    entered, resume = threading.Event(), threading.Event()
    analyze = backend.analyze

    def slow(handle, monitor):
        entered.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", slow)
    alias = workspace.start_open(OpenSpec("a"))
    try:
        assert entered.wait(5) and wait_until(lambda: not workspace._opening)
        for client in ("reading", "gone"):
            assert workspace.list(workspace.client(client))["current"] == "/b"
        workspace.release_client("gone")
        assert not workspace._leases.by_owner
    finally:
        resume.set()
    assert alias.done.wait(5) and alias.result["status"] == "ok"
    assert workspace.list(workspace.client("reading"))["current"] == "/b"
    assert workspace.list(workspace.client("gone"))["current"] == "/a"
    assert "released" not in workspace.close("/b", False, "closer")
    assert not workspace._leases._listed_defaults


def test_full_path_and_current_do_not_enumerate_existing_leases(workspace, monkeypatch):
    a = acquire(workspace, "/a")
    b = acquire(workspace, "/b")

    def unexpected(owner):
        pytest.fail(f"enumerated {owner}'s leases")

    monkeypatch.setattr(workspace._leases, "visible_keys", unexpected)
    assert workspace.resolve("/a", "me") is a
    assert workspace.resolve(None, "me") is b
    assert workspace.resolve(None) is b
    assert workspace.resolve("/b") is b
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.select("/a", "me", startup_only=True)


@pytest.mark.parametrize("order", [(0, 1, 2), (1, 2, 0)])
def test_last_successful_startup_alias_selects_the_default_for_new_clients(workspace, order):
    paths = ("/review.bin", "/second.bin", "review.bin")
    jobs = [Job("open_program", None) for _ in paths]
    for index in order:
        job = workspace.start_open(OpenSpec(paths[index], analyze=False), jobs[index])
        assert job.done.wait(5) and job.result["status"] == "ok"
        if index == 1:
            assert workspace.resolve(None, "early").key == "/second.bin"
    assert workspace.resolve(None, "early").key == "/second.bin"
    assert workspace.list("new")["current"] == "/review.bin"
    assert workspace.resolve(None, "new") is workspace.resolve(None) is workspace.sessions["/review.bin"]


def test_failed_startup_alias_does_not_replace_a_successful_default(workspace, backend, monkeypatch):
    for path in ("/a", "/b"):
        assert open_program(workspace, path, analyze=False).result["status"] == "ok"

    def fail(handle, monitor):
        raise OSError("analysis failed")

    monkeypatch.setattr(backend, "analyze", fail)
    assert open_program(workspace, "a").result["status"] == "error"
    assert workspace.resolve(None, "new") is workspace.resolve(None) is workspace.sessions["/b"]


def test_startup_waiters_respect_a_closed_lease_but_new_requests_can_select_again(workspace):
    owner = workspace.client("same-id")
    assert open_program(workspace, "/a").result["status"] == "ok"
    waiting = Job("execute", None, owner=owner)
    assert workspace.resolve(None, owner).key == "/a"
    assert workspace.resolve(None, "other").key == "/a"
    assert open_program(workspace, "/b").result["status"] == "ok"
    failed = workspace.start_open(OpenSpec("/missing"), Job("open_program", None, owner=owner))
    assert failed.done.wait(5) and failed.result["status"] == "error"
    assert workspace.resolve(None, owner).key == "/a"
    assert workspace.close(None, False, owner)["released"]
    fresh = Job("execute", None, owner=owner)
    assert workspace.select(None, owner, startup_only=True, startup_requested_at=fresh.created).session.key == "/b"
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.select(None, owner, startup_only=True, startup_requested_at=waiting.created)
    workspace.release_client(owner.id)
    assert owner not in workspace._leases._startup_closed_at
    replacement = workspace.client(owner.id)
    assert replacement is not owner
    binding = workspace.select(None, replacement, startup_only=True, startup_requested_at=waiting.created)
    assert binding.session.key == "/b"


@pytest.mark.parametrize("order", [("/a", "/b"), ("/b", "/a")])
def test_close_manual_default_uses_startup_request_order(workspace, backend, monkeypatch, order):
    resume = {key: threading.Event() for key in ("/a", "/b")}
    analyze = backend.analyze

    def pause(handle, monitor):
        assert resume[handle.key].wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", pause)
    jobs = {key: workspace.start_open(OpenSpec(key)) for key in resume}
    try:
        assert wait_until(lambda: all(job.phase == "analyzing" for job in jobs.values()))
        manual = acquire(workspace, "/c")
        for key in order:
            resume[key].set()
            assert jobs[key].done.wait(5) and jobs[key].result["status"] == "ok"
            assert workspace.resolve(None, "me") is manual
    finally:
        for gate in resume.values():
            gate.set()
    assert workspace.close(None, False, "me")["current"] == "/b"
    assert workspace.resolve(None, "me").key == "/b"


def test_open_accepted_before_another_but_dispatched_last_does_not_redirect_edits(workspace):
    earlier = Job("open_program", None, owner="client")
    later = acquire(workspace, "/later", "client")
    assert workspace.start_open(OpenSpec("/earlier"), earlier).done.wait(5)
    assert earlier.result["status"] == "ok" and not earlier.result["current"]
    assert workspace.resolve(None, "client") is workspace.resolve(None) is later
    workspace.release_client("client")
    assert "client" not in workspace._leases._selected_at


@pytest.mark.parametrize("cancel_first", [False, True])
def test_failed_later_request_cannot_suppress_the_last_success(workspace, backend, monkeypatch, cancel_first):
    acquire(workspace, "/original")
    resume = threading.Event()
    analyze = backend.analyze

    def controlled(handle, monitor):
        if handle.key == "/good":
            assert resume.wait(5)
            return analyze(handle, monitor)
        assert monitor.wait(5)
        raise ExecutionInterrupted("cancelled")

    monkeypatch.setattr(backend, "analyze", controlled)
    good = workspace.start_open(OpenSpec("/good"), Job("open_program", None, owner="me"))
    assert wait_until(lambda: good.phase == "analyzing")
    later = workspace.start_open(OpenSpec("/cancel"), Job("open_program", None, owner="me"))
    try:
        assert wait_until(lambda: later.phase == "analyzing")
        if cancel_first:
            assert later.cancel() and later.done.wait(5)
        resume.set()
        assert good.done.wait(5) and good.result["status"] == "ok"
    finally:
        resume.set()
        later.cancel()
    assert later.done.wait(5) and later.result["status"] == "cancelled"
    assert workspace.resolve(None, "me").key == workspace.resolve(None).key == "/good"
    assert workspace._leases._selected_at == {None: good.created, "me": good.created}


def test_failed_startup_open_never_becomes_a_default(workspace, backend, monkeypatch):
    assert open_program(workspace, "/good").result["status"] == "ok"
    good = workspace.resolve(None, "early")
    saving, resume = threading.Event(), threading.Event()
    original = backend.save

    def refuse_bad(handle, monitor):
        if handle.key == "/bad":
            saving.set()
            assert resume.wait(5)
            raise MechaError("SAVE_REFUSED", "simulated failure")
        original(handle, monitor)

    monkeypatch.setattr(backend, "save", refuse_bad)
    job = workspace.start_open(OpenSpec("/bad"))
    try:
        assert saving.wait(5)
        assert workspace.list("during")["current"] == good.key
        waiting = workspace.select("/bad", "during")
        assert workspace.resolve(None, "during") is good
    finally:
        resume.set()
    assert job.done.wait(5) and job.result["error"]["type"] == "SAVE_REFUSED"
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.validate(waiting)
    for owner in ("early", "during", "new"):
        assert workspace.list(owner)["current"] == good.key
        assert workspace.visible_keys(owner) == [good.key]
        assert workspace.resolve(None, owner) is good
    workspace.close(good.key, False)
    assert workspace.current is None
    assert acquire(workspace, "/bad").program.changed


@pytest.mark.parametrize("owner", [None, "caller"])
def test_first_cancelled_open_drops_provisional_leases(workspace, backend, owner):
    backend.analysis_seconds = 30
    job = workspace.start_open(OpenSpec("/slow"), Job("open_program", None, owner=owner))
    try:
        assert wait_until(lambda: job.phase == "analyzing")
        assert workspace.list("caller")["current"] is None
        assert workspace.resolve("/slow", "caller").current_job is job
        with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
            workspace.resolve(None, "caller")
    finally:
        job.cancel()
    assert job.done.wait(5) and job.result["status"] == "cancelled"
    assert not workspace._leases.by_owner and not workspace._leases._preopened and not workspace._leases._provisional
    assert "/slow" not in workspace.sessions and backend.files["/slow"].closed
    assert workspace.list("caller")["programs"] == []
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.resolve(None, "caller")
    assert acquire(workspace, "/slow", "caller") is workspace.resolve(None, "caller")


@pytest.mark.parametrize("state", ["clean", "dirty", "another_owner"])
def test_cancelled_reopen_after_disconnect_rechecks_the_last_lease(workspace, backend, state):
    first, second = workspace.client("one"), workspace.client("two")
    session = acquire(workspace, "/slow", first)
    if state == "another_owner":
        assert acquire(workspace, session.key, "third") is session
    session.program.changed = state == "dirty"
    backend.analysis_seconds = 30
    job = workspace.start_open(OpenSpec(session.key, analyze=True), Job("open_program", session.key, owner=second))
    try:
        assert wait_until(lambda: job.phase == "analyzing")
        workspace.release_client(first.id)
    finally:
        job.cancel()
    assert job.done.wait(5) and job.result["status"] == "cancelled"
    workspace.release_client(second.id)
    assert not workspace._leases._provisional
    if state == "clean":
        session._thread.join(2)
        assert not session._thread.is_alive() and session.program.closed
        assert not workspace._leases.by_owner and session.key not in workspace.sessions
    elif state == "dirty":
        assert not workspace._leases.by_owner and session.program.changed
        assert acquire(workspace, session.key, "recovery") is session
    else:
        assert workspace.resolve(session.key, "third") is session


def test_failed_open_does_not_revoke_an_existing_lease(workspace, backend, monkeypatch):
    session = acquire(workspace, "/a")
    original = workspace.select(None, "me")

    def refused(*args):
        raise MechaError("SAVE_REFUSED", "simulated failure")

    with monkeypatch.context() as patch:
        patch.setattr(backend, "save", refused)
        job = workspace.start_open(OpenSpec("/a"), Job("open_program", None, owner="me"))
        assert job.done.wait(5) and job.result["error"]["type"] == "SAVE_REFUSED"
    workspace.validate(original)
    assert workspace.resolve(None, "me") is session


def test_save_failure_records_committed_analysis_for_recovery(workspace, backend, monkeypatch):
    def fail_save(handle, monitor):
        raise OSError("disk full")

    log = OperationLog(None)
    try:
        job = Job("open_program", "/new", owner="client", journal=log)
        assert log.reserve(job.id, job.kind, "fingerprint", "/new")
        monkeypatch.setattr(backend, "save", fail_save)
        assert workspace.start_open(OpenSpec("/new"), job).done.wait(5)
        receipt = log.receipt(job.id, offset=0)
        for result in (job.result, receipt):
            assert result["status"] == "error" and result["error"]["type"] == "OSError"
            assert result["analysis"] == "completed" and result["modified"] and result["unsaved"]
        assert receipt["effects"] == [{"program": "/new", "kind": "analyze", "count": 1}]
        assert [event["kind"] for event in receipt["events"]] == ["analyze"]
        assert not workspace.visible_keys("client")
        assert acquire(workspace, "/new", "client").program.changed
        workspace.close("/new", False, "client")
    finally:
        log.close()


@pytest.mark.parametrize("case", ["close", "disconnect", "preopened", "save_error"])
def test_namespace_finalizers_run_outside_both_workspace_locks(workspace, backend, monkeypatch, case):
    owner = workspace.client("a")
    if case == "preopened":
        open_program(workspace, "/shared")
    session = acquire(workspace, "/shared", owner)
    if case != "save_error":
        acquire(workspace, "/shared", "b")
    else:
        session.program.changed = True

        def fail_save(handle, monitor):
            raise OSError("disk full")

        monkeypatch.setattr(backend, "save", fail_save)

    entered, resume = threading.Event(), threading.Event()

    class Finalizer:
        def __del__(self):
            entered.set()
            resume.wait(5)

    session.namespaces[owner] = {"last": Finalizer()}
    release = (
        (lambda: workspace.close("/shared", False, owner))
        if case == "close"
        else (lambda: workspace.release_client(owner.id))
    )
    thread = threading.Thread(target=release)
    thread.start()
    try:
        assert entered.wait(2)
        for lock in (workspace._lock, workspace._binding_lock):
            assert lock.acquire(timeout=0.2)
            lock.release()
    finally:
        resume.set()
        thread.join(5)
    assert not thread.is_alive()
    if case == "save_error":
        workspace.close("/shared", False)


@pytest.mark.parametrize("save", [False, True])
@pytest.mark.parametrize("error", [MechaError("SAVE_REFUSED", "simulated failure"), OSError("disk full")])
def test_departure_save_error_releases_owner_for_explicit_recovery(workspace, backend, monkeypatch, error, save):
    old = workspace.client("connection")
    session = acquire(workspace, "/a", old)
    program = session.program
    session.namespaces[old] = {"private": "old"}
    program.changed = True

    def refused(*args):
        raise error

    with monkeypatch.context() as patch:
        patch.setattr(backend, "save", refused)
        workspace.release_client(old.id)
    assert old.retired and old not in workspace._leases.by_owner and old not in session.namespaces
    assert program.changed and not program.closed
    new = workspace.client("connection")
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.resolve(None, new)
    assert acquire(workspace, "/a", new) is session
    result = workspace.close(None, save, new)
    assert "released" not in result and result["saved"] is save
    assert program.closed and not workspace.sessions
    workspace.shutdown()
    assert program.saved == int(save)


def test_failed_disconnect_save_leaves_other_client_in_control(workspace, backend, monkeypatch):
    old, other = workspace.client("old"), workspace.client("other")
    session = acquire(workspace, "/a", old)
    assert acquire(workspace, "/a", other) is session
    session.namespaces.update({old: {"old": True}, other: {"kept": True}})
    session.program.changed = True

    def refused(*args):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(backend, "save", refused)
        workspace.release_client(old.id)
    assert session.namespaces == {other: {"kept": True}}
    assert workspace.resolve(None, other) is session
    assert "discarded" in workspace.close(None, False, other)["note"]


@pytest.mark.parametrize("analyze", [None, True])
def test_analyze_request_while_busy_does_not_claim_it_ran(workspace, analyze):
    a = acquire(workspace, "/a", "one")
    b = acquire(workspace, "/b", "two")
    started, resume = threading.Event(), threading.Event()
    running = Job("execute", a.key, owner="one")
    a.namespaces["one"] = {"started": started, "resume": resume}
    wait = a.execute("started.set()\nresume.wait(5)", timeout=10, max_output_chars=1000)
    assert a.submit(running, wait, wait=2)
    try:
        assert started.wait(5)
        job = workspace.start_open(OpenSpec("/a", analyze=analyze), Job("open_program", None, owner="two"))
        assert job.done.wait(5)
        result = job.result
        assert not result["analyzed"] and result["busy_with"]["kind"] == "execute"
        if analyze:
            assert result["status"] == "busy" and result["error"]["type"] == "BUSY"
            assert workspace.resolve(None, "two") is b and workspace.visible_keys("two") == [b.key]
        else:
            assert result["status"] == "ok" and result["analysis"] == "skipped" and result["hint"]
    finally:
        resume.set()
    assert running.done.wait(5)
    retry = workspace.start_open(OpenSpec("/a", analyze=True), Job("open_program", None, owner="two"))
    assert retry.done.wait(5) and retry.result["analysis"] == "completed"
    assert workspace.resolve(None, "two") is a


def test_first_use_during_a_later_startup_open_keeps_the_successful_default(workspace, backend, monkeypatch):
    assert open_program(workspace, "/ready").result["status"] == "ok"
    entered, resume = threading.Event(), threading.Event()
    analyze = backend.analyze

    def wait_to_analyze(handle, monitor):
        entered.set()
        assert resume.wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", wait_to_analyze)
    opening = workspace.start_open(OpenSpec("/slow"))
    try:
        assert entered.wait(5)
        assert workspace.resolve(None, "first").key == "/ready"
        repeat = workspace.start_open(OpenSpec("/slow", analyze=True), Job("open_program", None, owner="other"))
        assert repeat.done.wait(5) and repeat.result["status"] == "busy"
        with pytest.raises(MechaError, match="BUSY"):
            workspace.close("/slow", False, "first")
    finally:
        resume.set()
    assert opening.done.wait(5) and opening.result["status"] == "ok"
    assert workspace.resolve(None, "first").key == "/ready"
    assert workspace.resolve(None, "after").key == "/slow"


def test_first_use_while_all_startup_programs_are_analyzing_keeps_first_default(workspace, backend, monkeypatch):
    resume = {key: threading.Event() for key in ("/a", "/b")}
    analyze = backend.analyze

    def pause(handle, monitor):
        assert resume[handle.key].wait(5)
        return analyze(handle, monitor)

    monkeypatch.setattr(backend, "analyze", pause)
    a, b = (workspace.start_open(OpenSpec(key)) for key in resume)
    try:
        assert wait_until(lambda: a.phase == b.phase == "analyzing")
        waiting = workspace.select("/a", "early")
        assert workspace.list("early")["current"] is None
        resume["/a"].set()
        assert a.done.wait(5) and a.result["status"] == "ok"
        assert workspace.resolve(None, "early") is waiting.session
    finally:
        for gate in resume.values():
            gate.set()
    assert b.done.wait(5) and b.result["status"] == "ok"
    workspace.validate(waiting)
    assert workspace.resolve(None, "early") is waiting.session
    assert workspace.list("early")["current"] == "/a"
    assert workspace.resolve(None, "new").key == "/b"


def test_failed_last_close_restores_startup_program_to_clients_arriving_during_save(workspace, backend, monkeypatch):
    for key in ("/a", "/b"):
        assert open_program(workspace, key).result["status"] == "ok"
    a = workspace.resolve("/a", "first")
    assert workspace.close("/a", False, "declined")["released"]
    entered, resume = threading.Event(), threading.Event()

    def fail_save(handle, monitor):
        entered.set()
        assert resume.wait(5)
        raise OSError("disk full")

    a.program.changed = True
    with monkeypatch.context() as patch, ThreadPoolExecutor() as pool:
        patch.setattr(backend, "save", fail_save)
        closing = pool.submit(workspace.close, "/a", True, "first")
        try:
            assert entered.wait(5)
            b = workspace.select("/b", "during")
            assert workspace.visible_keys("during") == ["/b"]
        finally:
            resume.set()
        with pytest.raises(OSError, match="disk full"):
            closing.result(timeout=5)
    workspace.validate(b)
    assert workspace.resolve(None, "during") is b.session
    assert workspace.resolve("/a", "during") is a
    assert workspace.visible_keys("declined") == ["/b"]
