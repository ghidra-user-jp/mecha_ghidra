"""Result rendering, transport security, the command line, path policy and job records."""

from __future__ import annotations

import json
import os
import time

import pytest
from jsonschema import Draft202012Validator

from mecha_ghidra import cli
from mecha_ghidra.config import Settings
from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import Capabilities
from mecha_ghidra.runtime.jobs import JobRegistry
from mecha_ghidra.runtime.paths import file_sha256, resolve_import_path
from mecha_ghidra.server.envelope import error_envelope, render, render_value, to_call_result
from mecha_ghidra.server.tools import EXECUTION_SCHEMA, build_tools
from mecha_ghidra.server.transports import BearerToken, normalize_http_path, transport_security


def test_render_value_shapes():
    assert render_value("int main(void)\n{\n}") == "int main(void)\n{\n}"
    assert render_value({"a": "x\ny", "b": "z\nw"}) == "=== a ===\nx\ny\n\n=== b ===\nz\nw"
    assert render_value([{"n": 1}, {"n": 2}]) == '[\n{"n":1},\n{"n":2}\n]'
    assert render_value([1, 2, 3]) == "[1,2,3]"
    assert render_value({"k": 1}) == '{"k":1}'


def test_render_error_with_java_details_and_hints():
    envelope = {
        "status": "error",
        "program": "/a.exe",
        "error": {
            "type": "db.NoTransactionException",
            "message": "Transaction has not been started",
            "traceback": 'Traceback (most recent call last):\n  File "<execute#1>", line 1\ndb.NoTransactionException: Transaction has not been started\n',
            "java": {
                "class": "db.NoTransactionException",
                "frames": ["db.DBHandle.checkTransaction(DBHandle.java:404)"],
            },
            "hints": ["use db.write"],
        },
    }
    text = render("execute", envelope)
    assert text.startswith("[error] /a.exe")
    assert "at db.DBHandle.checkTransaction" in text and "--- hint: use db.write" in text
    assert text.count("Transaction has not been started") == 1


def test_result_that_violates_the_schema_becomes_an_internal_error():
    validator = Draft202012Validator(EXECUTION_SCHEMA)
    broken = to_call_result("execute", {"status": "weird"}, validator)
    assert broken.is_error is True
    assert broken.structured_content["error"]["type"] == "INTERNAL_ERROR"
    fine = to_call_result("execute", {"status": "ok", "result": 1}, validator)
    assert fine.is_error is False and fine.structured_content == {"status": "ok", "result": 1}
    for status in ("timeout", "cancelled"):
        assert to_call_result("execute", {"status": status}, validator).is_error is True
    for status in ("running", "busy"):
        assert to_call_result("execute", {"status": status}, validator).is_error is False


def test_error_envelope():
    known = error_envelope(MechaError("PROGRAM_NOT_OPEN", "none open", hint="open one"))
    assert known == {
        "status": "error",
        "error": {"type": "PROGRAM_NOT_OPEN", "message": "none open", "hints": ["open one"]},
    }
    assert error_envelope(ValueError("x"))["error"]["type"] == "INTERNAL_ERROR"


def test_tool_descriptions_follow_the_backend():
    headless = {tool.name: tool for tool in build_tools(Settings(), Capabilities())}
    gui = {
        tool.name: tool
        for tool in build_tools(
            Settings(backend="gui"), Capabilities(import_files=False, analyze=False, save_on_close=False, gui=True)
        )
    }
    assert "imported into the Ghidra project" in headless["open_program"].tool.description
    assert "user's Ghidra project" in gui["open_program"].tool.description
    assert "class Gui" not in headless["execute"].tool.description
    assert headless["search"].needs_ghidra is False and headless["execute"].needs_ghidra is True
    read_only = {tool.name: tool for tool in build_tools(Settings(read_only=True), Capabilities())}
    assert "READ-ONLY" in read_only["execute"].tool.description


def test_transport_security_accepts_only_loopback_by_default():
    for host in ("127.0.0.1", "localhost", "0.0.0.0", "::"):
        settings = transport_security(host)
        assert settings.enable_dns_rebinding_protection is True
        assert "127.0.0.1:*" in settings.allowed_hosts and "localhost" in settings.allowed_hosts
        assert not any("192.168" in allowed for allowed in settings.allowed_hosts)
    fixed = transport_security("192.168.1.5")
    assert fixed.allowed_hosts == ["192.168.1.5", "192.168.1.5:*"]
    assert "[fe80::1]" in transport_security("fe80::1").allowed_hosts
    assert (
        normalize_http_path("mcp/") == "/mcp"
        and normalize_http_path("/") == "/mcp"
        and normalize_http_path("/a/b") == "/a/b"
    )


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_bearer_token_middleware(anyio_backend):
    calls: list[str] = []
    sent: list[dict] = []

    async def inner(scope, receive, send):
        calls.append(scope["type"])

    async def send(message):
        sent.append(message)

    guarded = BearerToken(inner, "s3cret")
    await guarded({"type": "http", "headers": [(b"authorization", b"Bearer s3cret")]}, None, send)
    assert calls == ["http"] and sent == []
    await guarded({"type": "http", "headers": [(b"authorization", b"Bearer wrong")]}, None, send)
    await guarded({"type": "http", "headers": []}, None, send)
    assert calls == ["http"]
    assert [message["status"] for message in sent if message["type"] == "http.response.start"] == [401, 401]
    await guarded({"type": "lifespan"}, None, send)
    assert calls == ["http", "lifespan"]


def parse(*argv: str):
    return cli.settings_from_args(cli.build_parser().parse_args(list(argv)))


def test_cli_defaults_and_aliases(monkeypatch):
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    settings = parse()
    assert (settings.backend, settings.transport, settings.read_only, settings.autosave) == (
        "headless",
        "stdio",
        False,
        True,
    )
    assert settings.reply_deadline == 45.0 and settings.default_timeout == 120.0 and settings.max_output_chars == 24_000
    http = parse("--transport", "streamable-http", "--mcp-host", "0.0.0.0", "--mcp-port", "9000", "--mcp-path", "/x")
    assert (http.transport, http.host, http.port, http.http_path) == ("http", "0.0.0.0", 9000, "/x")
    options = parse(
        "--open",
        "a.bin",
        "--open",
        "/b",
        "--import-root",
        "/samples",
        "--read-only",
        "--no-autosave",
        "--reply-deadline-seconds",
        "0",
    )
    assert options.open_paths == ("a.bin", "/b") and str(options.import_roots[0]) == "/samples"
    assert options.read_only and not options.autosave and options.reply_deadline == 0.0
    assert options.features() == {"gui": False, "shared": False, "bsim": False, "write": False}


def test_cli_secrets_are_taken_out_of_the_environment(monkeypatch):
    monkeypatch.setenv("GS_PASS", "hunter2")
    monkeypatch.setenv("BSIM_PASS", "bsim-secret")
    monkeypatch.setenv("TOKEN", "tok")
    settings = parse(
        "--ghidra-server-user", "alice", "--ghidra-server-password-env", "GS_PASS",
        "--bsim-url", "postgresql://db:5432/bsim", "--bsim-password-env", "BSIM_PASS", "--auth-token-env", "TOKEN",
    )  # fmt: skip
    assert settings.shared.user == "alice" and settings.shared.password == "hunter2"
    assert settings.bsim.password == "bsim-secret" and settings.auth_token == "tok"
    assert not {"GS_PASS", "BSIM_PASS", "TOKEN"} & set(os.environ)
    assert "hunter2" not in repr(settings) and "bsim-secret" not in repr(settings) and "tok'" not in repr(settings)
    assert settings.features()["shared"] and settings.features()["bsim"]


def test_cli_rejects_inconsistent_options(monkeypatch):
    monkeypatch.delenv("NOT_SET_ANYWHERE", raising=False)
    for argv in (
        ("--ghidra-server-user", "alice"),
        ("--ghidra-server-user", "alice", "--ghidra-server-password-env", "NOT_SET_ANYWHERE"),
        ("--bsim-password-env", "X"),
        ("--backend", "gui", "--ghidra-server-user", "a", "--ghidra-server-password-env", "HOME"),
    ):
        with pytest.raises(SystemExit):
            parse(*argv)


def test_api_command_prints_the_digest(capsys, monkeypatch):
    cli.main(["api"])
    assert "class Database" in capsys.readouterr().out


def test_doctor_reports_a_missing_decompiler(tmp_path, capsys, monkeypatch):
    install = tmp_path / "ghidra_12.2_PUBLIC"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text("application.version=12.2\napplication.java.min=25\n")
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.delenv("JAVA_HOME_OVERRIDE", raising=False)
    assert cli.doctor(Settings(ghidra_path=install)) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ghidra"] == {"path": str(install), "version": "12.2", "requires_java": "25"}
    assert report["decompiler"]["platform"] == cli.decompiler_platform() and report["decompiler"]["present"] is False
    assert any("native decompiler" in problem for problem in report["problems"])
    assert cli.doctor(Settings(ghidra_path=tmp_path / "nowhere")) == 1


def test_import_path_policy(tmp_path):
    allowed = tmp_path / "samples"
    allowed.mkdir()
    sample = allowed / "a.bin"
    sample.write_bytes(b"MZ" + b"\0" * 10)
    outside = tmp_path / "secret.bin"
    outside.write_bytes(b"x")
    assert resolve_import_path(str(sample), (allowed,)) == sample.resolve()
    assert resolve_import_path(str(outside), ()) == outside.resolve()
    with pytest.raises(MechaError) as refused:
        resolve_import_path(str(outside), (allowed,))
    assert refused.value.code == "PATH_NOT_ALLOWED"
    link = allowed / "link.bin"
    link.symlink_to(outside)
    with pytest.raises(MechaError):
        resolve_import_path(str(link), (allowed,))  # a link out of the root does not get around it
    with pytest.raises(MechaError) as missing:
        resolve_import_path(str(allowed / "nope.bin"), (allowed,))
    assert missing.value.code == "PROGRAM_NOT_FOUND" and str(allowed) in (missing.value.hint or "")
    assert file_sha256(sample) == file_sha256(sample) and len(file_sha256(sample)) == 64


def test_job_records():
    registry = JobRegistry()
    job = registry.create("execute", "/a.exe")
    assert registry.get(job.id) is job and len(job.id) >= 16 and registry.running() == [job]
    fired: list[str] = []
    job.on_cancel(fired.append)
    assert job.cancel("cancelled") is True and fired == ["cancelled"]
    assert job.finish({"status": "cancelled"}) is True and job.status == "cancelled"
    assert job.finish({"status": "ok"}) is False and job.result == {"status": "cancelled"}
    assert job.cancel() is False and registry.running() == []
    late = registry.create("execute", None)
    late.cancel("timeout")
    late.on_cancel(fired.append)  # a cancel that arrived before the work registered still fires
    assert fired[-1] == "timeout"
    with pytest.raises(MechaError) as unknown:
        registry.get("missing")
    assert unknown.value.code == "JOB_NOT_FOUND"
    assert {"job_id", "kind", "state", "elapsed_ms"} <= set(job.summary())
    done = registry.create("execute", None)
    done.finish({"status": "error"})
    assert done.status == "failed"
    time.sleep(0)
