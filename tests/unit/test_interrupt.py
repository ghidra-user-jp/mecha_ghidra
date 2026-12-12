"""Interruption across repeated executions of the same source."""

import gc
import weakref

from mecha_ghidra.runtime.interrupt import MonitoringInterrupter, nested_code_objects


def test_timeout_stops_each_redefinition_before_the_loop_ends(run, session):
    code = """
        import time
        def scan():
            global completed
            end = time.monotonic() + 2
            while time.monotonic() < end:
                pass
            completed = True
        completed = False
        scan()
    """
    for _ in range(3):
        result = run(code, timeout=0.1)
        assert result["status"] == "timeout"
        assert session.namespace["completed"] is False
        assert result["elapsed_ms"] < 1_800


def test_registration_tracks_each_live_copy_and_releases_dead_code():
    interrupter = MonitoringInterrupter()

    def register(number):
        code = compile("def f(): return 1", f"<execute#{number}>", "exec")
        interrupter.register(code)
        interrupter.register(code)
        return code, [weakref.ref(item) for item in nested_code_objects(code)]

    first, old = register(1)
    second, new = register(2)
    assert len(interrupter._codes) == len(old) + len(new)
    del first
    gc.collect()
    assert all(ref() is None for ref in old)
    assert len(interrupter._codes) == len(new)
    del second
    gc.collect()
    assert all(ref() is None for ref in new)
    assert not interrupter._codes
