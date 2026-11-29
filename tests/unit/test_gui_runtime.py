"""The GUI runtime's wiring around the Ghidra launch, with the launch itself replaced (no JVM)."""

from __future__ import annotations

import json
import os
import signal
import socket
import sys

import httpx2
import pytest

from mecha_ghidra.config import Settings
from mecha_ghidra.gui import launch as launch_module
from mecha_ghidra.gui import runtime as runtime_module
from mecha_ghidra.gui.launch import LaunchFailure
from mecha_ghidra.gui.registry import ProjectRegistry, claim_runtime
from tests.unit.gui_fakes import home_environment, make_project

HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
LIST_PROGRAMS = {
    "jsonrpc": "2.0",
    "id": 5,
    "method": "tools/call",
    "params": {"name": "list_programs", "arguments": {}},
}


class Exited(Exception):
    """Stands in for ``os._exit``."""


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    for name, value in home_environment(tmp_path / "home").items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "path", list(sys.path))  # run() edits sys.path: only this copy

    def exit_now(code):
        raise Exited(code)

    monkeypatch.setattr(runtime_module, "_hard_exit", exit_now)
    gpr = make_project(tmp_path / "project")
    registry = ProjectRegistry(gpr)
    registration = claim_runtime(registry, wait_for_launch=True)
    settings = Settings(backend="gui", transport="http", project_location=gpr, reply_deadline=0.3)
    instance = runtime_module.GuiRuntime(settings, registration, detached=True)
    monkeypatch.setattr(instance, "_watch_signals", lambda: None)
    yield instance
    instance.backend.stop.set()
    registration.close()


def structured(response: httpx2.Response) -> dict:
    """The tool result of a response that is a JSON body or an SSE stream."""
    text = response.text
    if response.headers["content-type"].startswith("text/event-stream"):
        text = next(line[5:] for line in reversed(text.splitlines()) if line.startswith("data:") and '"id"' in line)
    return json.loads(text)["result"]["structuredContent"]


def test_the_listener_answers_before_the_jvm_starts_and_a_failed_launch_ends_the_runtime(runtime):
    registry = runtime.registration.registry
    seen: dict = {}

    def the_main_thread_instead_of_starting_ghidra():
        record = seen["record"] = registry.read()
        seen["cwd_on_path"] = os.getcwd() in sys.path
        seen["launch_lock_free"] = runtime.registration.launch_lock is None
        with httpx2.Client(trust_env=False) as http:
            seen["without_token"] = http.post(record.endpoint, json=LIST_PROGRAMS, headers=HEADERS).status_code
            authorized = {**HEADERS, "authorization": f"Bearer {record.token}"}
            seen["pending"] = structured(http.post(record.endpoint, json=LIST_PROGRAMS, headers=authorized))
        # The JVM came up, and the display check failed: GhidraRun is never started.
        runtime.launch.jvm_ready.set()
        runtime.launch._fail(LaunchFailure("display", "no display for the Ghidra GUI: this is a test"))

    runtime.launch.run = the_main_thread_instead_of_starting_ghidra
    with pytest.raises(Exited) as exited:
        runtime.run()
    assert exited.value.args == (1,)

    record = seen["record"]
    assert record.endpoint.startswith("http://127.0.0.1:") and record.endpoint.endswith("/mcp")
    assert record.token == runtime.registration.token and record.log_file == str(registry.log_path)
    assert (record.state, record.pid) == ("starting", os.getpid())
    assert seen["launch_lock_free"], "relays may look for the record as soon as it is written"
    assert seen["cwd_on_path"] is False, "PyGhidra must find nothing to remove from sys.path while threads import"
    assert seen["without_token"] == 401, "a detached runtime is reachable with its token only"
    # A call made while Ghidra starts is told what is pending instead of hanging.
    assert seen["pending"]["error"]["type"] == "STARTUP_PENDING"
    assert "JVM" in seen["pending"]["error"]["details"]["stage"]

    failed = registry.read()
    assert failed.state == "failed" and failed.failure["type"] == "STARTUP_FAILED"
    assert "no display" in failed.failure["message"] and failed.failure["details"] == {"stage": "display"}
    assert runtime.gate.state == "failed"
    port = int(record.endpoint.rsplit(":", 1)[1].split("/")[0])
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()


def test_without_a_listener_ghidra_is_not_started(runtime, monkeypatch):
    def cannot_serve(*args, **kwargs):
        raise OSError("address already in use")

    monkeypatch.setattr("mecha_ghidra.server.transports.serve_http", cannot_serve)
    started = []
    runtime.launch.run = lambda: started.append(True)
    assert runtime.run() == 1
    assert started == [], "no Ghidra without a server"
    failed = runtime.registration.registry.read()
    assert failed.state == "failed" and "could not start" in failed.failure["message"]


def test_signals_ask_ghidra_to_exit_once_it_is_up(runtime, monkeypatch):
    asked, detached = [], []
    monkeypatch.setattr(launch_module, "request_gui_exit", lambda: asked.append(True) or True)
    monkeypatch.setattr(runtime_module, "_detach_from_terminal", lambda: detached.append(True))

    # Before the project window exists there is nothing to save: the process just ends.
    with pytest.raises(Exited) as exited:
        runtime._on_signal(signal.SIGTERM)
    assert exited.value.args == (128 + signal.SIGTERM,) and asked == []

    runtime.launch.ghidra_run_started.set()
    runtime._on_signal(signal.SIGINT)
    runtime._on_signal(signal.SIGTERM)
    assert asked == [True, True], "each is handed to Ghidra, which shows one prompt (request_gui_exit dedupes)"
    if hasattr(signal, "SIGHUP"):
        runtime._on_signal(signal.SIGHUP)
        assert detached == [True] and len(asked) == 2, "a closed terminal leaves the GUI running"
    runtime._on_signal(250)  # not a signal: ignored

    runtime.launch.exiting.set()
    runtime._on_signal(signal.SIGTERM)
    assert len(asked) == 2, "once the JVM is exiting nothing calls into it"


def test_a_second_exit_request_does_not_stack_a_prompt():
    request = launch_module._ExitRequest()
    assert request.begin() is True
    assert request.begin() is False, "Ghidra is already asking about this exit"
    request.end()
    assert request.begin() is True
