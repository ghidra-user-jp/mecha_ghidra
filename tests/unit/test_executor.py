"""Result rule, namespace, output capture, errors, timeouts and the write bookkeeping."""

from __future__ import annotations

import threading
import time

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.interrupt import make_interrupter


def test_trailing_expression_is_the_result(run):
    result = run("x = 20\nx + 22")
    assert result["status"] == "ok"
    assert result["result"] == 42
    assert result["result_type"] == "int"


def test_single_expression_and_result_variable(run):
    assert run("'only'")["result"] == "only"
    assert run("result = [1, 2]")["result"] == [1, 2]


def test_stale_result_variable_is_not_returned(run):
    run("result = 'old'")
    later = run("y = 1")
    assert later["result"] is None
    assert "note" in later  # tells the model to end with an expression


def test_namespace_persists_between_calls(run):
    run("import math\ncounter = 1\ndef double(n):\n    return n * 2")
    result = run("counter += 1\n(counter, double(counter), math.floor(2.5))")
    assert result["result"] == [2, 4, 2]


def test_underscore_keeps_the_full_previous_result(run):
    first = run("list(range(5000))", max_output_chars=300)
    assert first["truncated"]["total_items"] == 5000
    assert first["truncated"]["shown_items"] < 5000
    assert run("len(_), _[4990:4993]")["result"] == [5000, [4990, 4991, 4992]]


def test_runtime_names_are_rebound_every_call(run, session):
    run("db = None\nprogram = 1")
    result = run("db is not None and program is not None and monitor is not None and callable(search)")
    assert result["result"] is True
    assert run("list(programs)")["result"] == [session.key]


def test_stdout_and_stderr_are_captured_per_call(run):
    result = run("import sys\nprint('to stdout')\nprint('to stderr', file=sys.stderr)\n7")
    assert result["stdout"] == "to stdout\n"
    assert result["stderr"] == "to stderr\n"
    assert result["result"] == 7
    assert "stdout" not in run("1")


def test_large_output_keeps_head_and_tail(run):
    result = run("for i in range(5000):\n    print('line', i)")
    assert "line 0\n" in result["stdout"]
    assert "line 4999" in result["stdout"]
    assert "characters omitted" in result["stdout"]


def test_exception_reports_only_user_frames_with_source_lines(run):
    result = run("def inner():\n    return {}['missing']\ninner()")
    assert result["status"] == "error"
    error = result["error"]
    assert error["type"] == "KeyError"
    assert "<execute#" in error["traceback"]
    assert "return {}['missing']" in error["traceback"]
    assert "mecha_ghidra" not in error["traceback"]


def test_variables_assigned_before_a_failure_are_kept(run):
    run("kept = 5\nraise ValueError('boom')")
    assert run("kept")["result"] == 5


def test_syntax_error_with_return_hint(run):
    result = run("return 5")
    assert result["status"] == "error"
    assert result["error"]["type"] == "SyntaxError"
    assert any("expression" in hint for hint in result["error"]["hints"])


def test_empty_code(run):
    assert run("   \n")["error"]["type"] == "EMPTY_CODE"


def test_indented_code_is_dedented(run):
    assert run("    a = 2\n    a * 3")["result"] == 6


def test_system_exit_does_not_kill_the_server(run):
    result = run("import sys\nsys.exit(3)")
    assert result["status"] == "error"
    assert result["error"]["type"] == "SystemExit"
    assert run("'still here'")["result"] == "still here"


def test_mecha_error_from_the_api_keeps_code_and_hint(run):
    result = run(
        "from mecha_ghidra.errors import MechaError\nraise MechaError('SOME_CODE', 'what happened', hint='do this')"
    )
    assert result["error"]["type"] == "SOME_CODE"
    assert result["error"]["hints"] == ["do this"]


def test_timeout_stops_a_python_loop_and_keeps_state(run):
    started = time.monotonic()
    result = run("n = 0\nwhile True:\n    n += 1", timeout=0.5)
    assert result["status"] == "timeout"
    assert time.monotonic() - started < 5
    assert run("n > 0")["result"] is True


def test_timeout_reaches_one_line_loops(run):
    assert run("x = [i for i in range(10**12)]", timeout=0.5)["status"] == "timeout"


def test_bare_except_cannot_swallow_the_interrupt(run):
    code = "hits = 0\nwhile True:\n    try:\n        while True:\n            pass\n    except:\n        hits += 1\n"
    assert run(code, timeout=0.5)["status"] == "timeout"
    code = (
        "while True:\n    try:\n        while True:\n            pass\n    except BaseException as e:\n        pass\n"
    )
    assert run(code, timeout=0.5)["status"] == "timeout"


def test_cancel_through_the_job(session, workspace):
    job = workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute("while True:\n    pass", timeout=30, max_output_chars=1000), wait=5)
    time.sleep(0.3)
    assert job.cancel("cancelled") is True
    assert job.done.wait(10)
    assert job.result["status"] == "cancelled"
    assert job.status == "cancelled"


def test_an_interrupt_that_outlasts_its_call_does_not_stop_the_next_one(run, backend, monkeypatch):
    """Cancelling the monitor runs its listeners (the decompiler's ends its process), so the interrupt can
    still be under way when the call it stopped has ended: what it arms then must not hit the next call."""
    from tests.fakes import FakeMonitor

    class SlowToCancel(FakeMonitor):
        def cancel(self):
            super().cancel()
            time.sleep(0.4)

    monkeypatch.setattr(backend, "new_monitor", SlowToCancel)
    assert run("monitor.wait(10)", timeout=0.2)["status"] == "timeout"  # ends as soon as the monitor is cancelled
    after = run("import time\ntime.sleep(0.6)\nx = 20\nx + 22")
    assert after["status"] == "ok" and after["result"] == 42, after


def test_settrace_strategy_also_interrupts(session, run, monkeypatch):
    session.interrupter = make_interrupter(prefer="settrace")
    assert session.interrupter.strategy == "settrace"
    assert run("while True:\n    pass", timeout=0.5)["status"] == "timeout"
    assert run("1 + 1")["result"] == 2


def test_generators_are_drained_and_kept(run):
    result = run("(i * i for i in range(4))")
    assert result["result"] == [0, 1, 4, 9]
    assert run("_")["result"] == [0, 1, 4, 9]


def test_unknown_objects_never_fail_serialization(run):
    result = run("class Odd:\n    pass\n[Odd(), {1, 2}, b'ab', (1, 2), {3: 'k'}, float('nan'), object]")
    assert result["status"] == "ok"
    values = result["result"]
    assert "Odd" in values[0]
    assert values[1:5] == [[1, 2], "6162", [1, 2], {"3": "k"}]
    assert values[5] == "nan"


def test_stray_threads_are_reported(run):
    result = run(
        "import threading, time\nthreading.Thread(target=time.sleep, args=(1.0,), name='left-behind').start()\n1"
    )
    assert result["stray_threads"] == ["left-behind"]


def test_write_goes_through_one_named_transaction(run, backend):
    result = run("db.write('tag things', lambda: 'done')")
    assert result["result"] == "done"
    assert backend.transactions == [("committed", "Mecha: tag things")]
    assert result["changes"] == [{"kind": "write", "count": 1, "example": "tag things"}]
    assert result["modified"] is True and result["unsaved"] is True


def test_write_rolls_back_when_the_function_raises(run, backend):
    result = run("def bad():\n    raise ValueError('no')\ndb.write('will fail', bad)")
    assert result["status"] == "error"
    assert backend.transactions == [("rolled_back", "Mecha: will fail")]
    assert "changes" not in result


def test_nested_writes_join_the_outer_transaction(run, backend, session):
    run(
        "def both():\n    db.write('inner one', lambda: 1)\n    db.write('inner two', lambda: 2)\ndb.write('outer', both)"
    )
    assert backend.transactions == [("committed", "Mecha: outer")]


def test_changes_before_a_failure_are_reported(run):
    result = run("db.write('first', lambda: 1)\ndb.write('second', lambda: 2)\nraise RuntimeError('later')")
    assert result["status"] == "error"
    assert result["changes"] == [{"kind": "write", "count": 2, "example": "first"}]


def test_write_needs_a_callable_and_a_description(run):
    assert run("db.write('x', 5)")["error"]["type"] == "BAD_ARGUMENT"
    assert run("db.write('', lambda: 1)")["error"]["type"] == "BAD_ARGUMENT"


def test_leaked_transaction_is_reported_and_blocks_writes(run, backend):
    backend.leaked = {"description": "left open", "id": 7, "open_subtransactions": ["left open"]}
    result = run("1")
    assert result["open_transaction"]["description"] == "left open"
    blocked = run("db.write('x', lambda: 1)")
    assert blocked["error"]["type"] == "OPEN_TRANSACTION"
    assert run("db.rollback_open_transaction()")["result"] == ["left open"]
    assert run("db.write('x', lambda: 1)")["status"] == "ok"


def test_read_only_refuses_writes(backend, workspace, session, run, monkeypatch):
    monkeypatch.setattr(session, "settings", type(session.settings)(read_only=True))
    assert run("db.write('x', lambda: 1)")["error"]["type"] == "READ_ONLY"
    assert run("db.save()")["error"]["type"] == "READ_ONLY"
    assert run("db.undo()")["error"]["type"] == "READ_ONLY"
    assert backend.transactions == []


def test_undo_and_save_delegate_to_the_backend(run, backend, session):
    saved_before = session.handle.program.saved
    run("db.write('one', lambda: 1)")
    assert run("db.undo()")["result"] == ["one"]
    run("db.write('two', lambda: 1)\ndb.save()")
    assert session.handle.program.saved == saved_before + 1


def test_optional_parts_raise_not_configured(run):
    for part in ("gui", "shared", "bsim"):
        error = run(f"db.{part}")["error"]
        assert error["type"] == "NOT_CONFIGURED"
        assert error["hints"]


def test_busy_session_refuses_a_second_job(session, workspace):
    first = workspace.jobs.create("execute", session.key)
    assert session.submit(
        first, session.execute("import time\ntime.sleep(1.0)\n1", timeout=10, max_output_chars=100), wait=1
    )
    second = workspace.jobs.create("execute", session.key)
    assert session.submit(second, session.execute("2", timeout=10, max_output_chars=100), wait=0.1) is False
    assert session.busy_with()["job_id"] == first.id
    assert first.done.wait(10)
    assert session.submit(second, session.execute("2", timeout=10, max_output_chars=100), wait=5)
    assert second.done.wait(10) and second.result["result"] == 2


def test_two_programs_run_at_the_same_time(workspace, session):
    from mecha_ghidra.runtime.backend import OpenSpec

    job = workspace.start_open(OpenSpec(path="/bin/other.exe"))
    assert job.done.wait(10)
    other = workspace.resolve("other.exe")
    barrier = threading.Barrier(2, timeout=5)
    for target in (session, other):
        target.namespace["barrier"] = barrier
    jobs = []
    for target in (session, other):
        item = workspace.jobs.create("execute", target.key)
        assert target.submit(item, target.execute("barrier.wait()\n'met'", timeout=10, max_output_chars=100), wait=1)
        jobs.append(item)
    assert all(item.done.wait(10) for item in jobs)
    assert [item.result["result"] for item in jobs] == ["met", "met"]


def test_resolve_errors_name_the_open_programs(workspace, session):
    with pytest.raises(MechaError) as raised:
        workspace.resolve("nothing-like-this")
    assert raised.value.code == "PROGRAM_NOT_OPEN"
    assert session.key in (raised.value.hint or "")
    assert workspace.resolve("sample.exe") is session
    assert workspace.resolve("SAMPLE.EXE") is session


def test_retained_foreign_db_cannot_join_another_calls_transaction(session, workspace, run):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert workspace.start_open(OpenSpec("/other")).done.wait(5)
    other = workspace.resolve("/other")
    assert run("other = programs['/other']")["status"] == "ok"
    entered, release = threading.Event(), threading.Event()
    other.namespace.update(entered=entered, release=release)
    job = workspace.jobs.create("execute", other.key)
    code = "def group():\n    entered.set()\n    release.wait(5)\n    raise ValueError('rollback')\ndb.write('group', group)"
    assert other.submit(job, other.execute(code, timeout=10, max_output_chars=1000), wait=1)
    assert entered.wait(5)
    try:
        blocked = run("other.write('independent', lambda: 7)")
        assert blocked["error"]["type"] == "BUSY"
    finally:
        release.set()
    assert job.done.wait(5) and job.result["status"] == "error"
    success = run("other.write('independent', lambda: 7)")
    assert success["result"] == 7 and success["modified"]
    assert other.key in success["changes"][0]["example"]
    workspace.close(other.key, False)
    assert run("other.write('stale', lambda: 7)")["error"]["type"] == "PROGRAM_NOT_OPEN"


def test_native_return_after_deadline_keeps_timeout_status(run):
    result = run("__import__('time').sleep(0.2)", timeout=0.05)
    assert result["status"] == "timeout"


def test_tracebacks_keep_sources_across_programs_and_reopens(workspace, session, run):
    from mecha_ghidra.runtime.backend import OpenSpec

    assert run("def original():\n    raise ValueError('source of original')")["status"] == "ok"
    for _ in range(2):
        assert workspace.start_open(OpenSpec("/other")).done.wait(5)
        other = workspace.resolve("/other")
        job = workspace.jobs.create("execute", other.key)
        assert other.submit(job, other.execute("pass\n'foreign source'", timeout=5, max_output_chars=200), wait=1)
        assert job.done.wait(5)
        trace = run("original()")["error"]["traceback"]
        assert "raise ValueError('source of original')" in trace and "foreign source" not in trace
        workspace.close(other.key, False)


def test_cancel_during_native_write_rolls_back(session, workspace, backend):
    entered, release = threading.Event(), threading.Event()
    session.namespace.update(entered=entered, release=release)
    job = workspace.jobs.create("execute", session.key)
    code = "def edit():\n    entered.set()\n    return release.wait(5)\ndb.write('waiting edit', edit)"
    assert session.submit(job, session.execute(code, timeout=10, max_output_chars=500), wait=1)
    assert entered.wait(5)
    try:
        assert job.cancel()
    finally:
        release.set()
    assert job.done.wait(5)
    assert job.result["status"] == "cancelled"
    assert ("rolled_back", "Mecha: waiting edit") in backend.transactions


def test_background_db_write_cannot_join_a_managed_transaction(run):
    result = run("""
        from concurrent.futures import ThreadPoolExecutor
        def work():
            try:
                db.write("worker edit", lambda: 1)
            except Exception as error:
                return error.code
        def group():
            with ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(work).result(3)
        db.write("managed edit", group)
    """)
    assert result["result"] == "BUSY"
