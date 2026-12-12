"""Regression cases for program identity, failed saves and Ghidra address spaces."""

from __future__ import annotations

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import OpenSpec
from tests.conftest import FIXTURE


def open_session(workspace, path, **options):
    job = workspace.start_open(OpenSpec(path=str(path), analyze=False, **options))
    assert job.done.wait(60) and job.result["status"] == "ok", job.result
    return workspace.resolve(job.result["program"])


def execute(session, code):
    job = session.workspace.jobs.create("execute", session.key)
    assert session.submit(job, session.execute(code, timeout=30, max_output_chars=2000), wait=2)
    assert job.done.wait(40) and job.result["status"] == "ok", job.result
    return job.result["result"]


def test_import_respects_loader_and_compiler(ghidra, tmp_path):
    workspace = ghidra.workspace
    binary = tmp_path / "formats.exe"
    binary.write_bytes(FIXTURE.read_bytes() + b"loader regression")
    pe = open_session(workspace, binary)
    language = str(pe.program.getLanguageID())
    raw = open_session(workspace, binary, language=language, loader="BinaryLoader", compiler="windows")
    gcc = open_session(workspace, binary, language=language, loader="BinaryLoader", compiler="gcc")
    try:
        assert len({pe.key, raw.key, gcc.key}) == 3
        assert str(raw.program.getExecutableFormat()) != str(pe.program.getExecutableFormat())
        assert str(gcc.program.getCompilerSpec().getCompilerSpecID()) == "gcc"
        assert open_session(workspace, binary, language=language, loader="BinaryLoader", compiler="windows") is raw
        with pytest.raises(MechaError, match="IMPORT_OPTIONS_MISMATCH"):
            ghidra.backend.locate(OpenSpec(pe.key, loader="BinaryLoader"))
    finally:
        for session in (pe, raw, gcc):
            workspace.close(session.key, False)


def test_read_only_project_file_survives_failed_close(ghidra, tmp_path):
    workspace = ghidra.workspace
    binary = tmp_path / "read-only.exe"
    binary.write_bytes(FIXTURE.read_bytes() + b"failed save regression")
    session = open_session(workspace, binary)
    key, domain_file = session.key, session.handle.domain_file
    workspace.close(key, False)
    domain_file.setReadOnly(True)
    try:
        session = open_session(workspace, key)
        execute(session, "db.set_comment(db.info.min_address, 'recoverable')")
        with pytest.raises(MechaError, match="SAVE_REFUSED"):
            workspace.close(key, True)
        assert workspace.resolve(key) is session
        assert execute(session, "db.comments(db.info.min_address)") == {"eol": "recoverable"}
        assert workspace.close(key, False)["saved"] is False
    finally:
        domain_file.setReadOnly(False)


def test_high_and_overlay_addresses_round_trip(ghidra, tmp_path):
    binary = tmp_path / "addresses.bin"
    binary.write_bytes(bytes(range(32)))
    session = open_session(ghidra.workspace, binary, language="x86:LE:64:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            import jpype
            memory = program.getMemory()
            space = program.getAddressFactory().getDefaultAddressSpace()
            def create_blocks():
                high = space.getAddress("ffff800000001000")
                memory.createInitializedBlock("high", high, 32, jpype.JByte(22), monitor, False)
                block = memory.createInitializedBlock("bank", db.address(0x1000), 32, jpype.JByte(-112), monitor, True)
                start = block.getStart()
                program.getListing().createData(start, db.types.get("int").raw)
                flat.disassemble(start.add(4))
                return start
            addr = db.write("map test blocks", create_blocks)
            data = db.data_at(addr)
            insn = db.disassemble(addr.add(4), count=1)[0]
            (db.bytes(0xffff800000001000, 1), db.bytes("0xffff800000001000", 1),
             data.address, str(db.address(data)), insn.address, str(db.address(insn)), str(insn))
        """,
        )
        assert result[:2] == ["16", "16"]
        assert "bank" in result[2] and result[2] == result[3]
        assert "bank" in result[4] and result[4] == result[5] and result[4] in result[6]
    finally:
        ghidra.workspace.close(session.key, False)


def test_cross_program_write_is_independent_of_a_concurrent_rollback(ghidra, tmp_path):
    import threading

    workspace = ghidra.workspace
    first, second = tmp_path / "caller.bin", tmp_path / "target.bin"
    first.write_bytes(b"one test block")
    second.write_bytes(b"another test block")
    options = {"language": "x86:LE:32:default", "loader": "BinaryLoader"}
    caller = open_session(workspace, first, **options)
    target = open_session(workspace, second, **options)
    ready = target.namespace["ready"] = threading.Event()
    release = target.namespace["release"] = threading.Event()
    job = workspace.jobs.create("execute", target.key)
    try:
        execute(caller, f"other = programs[{target.key!r}]")
        group = """
            def change():
                db.set_comment(db.info.min_address, "temporary")
                ready.set()
                release.wait(10)
                raise ValueError("rollback")
            db.write("group", change)
        """
        assert target.submit(job, target.execute(group, timeout=20, max_output_chars=800), wait=2)
        assert ready.wait(10)
        code = """
            try:
                other.set_comment(other.info.min_address, "independent")
            except Exception as error:
                result = error.code
            else:
                result = "applied"
        """
        assert execute(caller, code) == "BUSY"
        release.set()
        assert job.done.wait(10) and job.result["status"] == "error"
        assert execute(target, "db.comments(db.info.min_address)") == {}
        assert execute(caller, code) == "applied"
        assert execute(target, "db.comments(db.info.min_address)") == {"eol": "independent"}
    finally:
        release.set()
        workspace.close(target.key, False)
        workspace.close(caller.key, False)


def test_raw_layout_is_applied_before_analysis_and_part_of_identity(ghidra, tmp_path):
    workspace = ghidra.workspace
    binary = tmp_path / "mapped.bin"
    binary.write_bytes(bytes(range(64)))
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default"}
    first = open_session(workspace, binary, **options, image_base=0x4000, entry_point=0x4004)
    second = open_session(workspace, binary, **options, image_base=0x5000, entry_point=0x5004)
    third = open_session(workspace, binary, **options, image_base=0x4000, entry_point=0x4008)
    try:
        assert len({first.key, second.key, third.key}) == 3
        card = workspace.card(first)
        assert card["image_base"] == "0x4000" and card["entry_point"] == "0x4004"
        assert card["analyzed"] is False
        assert execute(first, "int(program.getMemory().getByte(db.address(0x4004)))") == 4
        assert execute(first, "program.getSymbolTable().isExternalEntryPoint(db.address(0x4004))")
        assert open_session(workspace, binary, **options, image_base=0x4000, entry_point=0x4004) is first
        bad = workspace.start_open(OpenSpec(str(binary), analyze=False, **options, entry_point=0xFFFF))
        assert bad.done.wait(30) and bad.result["status"] == "error"
    finally:
        for session in (first, second, third):
            workspace.close(session.key, False)


def test_long_string_suffix_and_all_type_members_are_available(ghidra, tmp_path):
    binary = tmp_path / "long-string.bin"
    binary.write_bytes(b"A" * 2000 + b"MARKER\x00")
    session = open_session(ghidra.workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        result = execute(
            session,
            """
            db.write('define string', lambda: flat.createAsciiString(db.address(0)))
            match = db.strings('MARKER', min_length=2006)[0]
            (len(match.value), match.value[-6:])
        """,
        )
        assert result == [2006, "MARKER"]
        assert execute(
            session,
            """
            from ghidra.program.model.data import EnumDataType
            from mecha_ghidra.api.types import data_type_model
            kind = EnumDataType("LongEnum", 4)
            for i in range(401):
                kind.add("F%03d" % i, i)
            model = data_type_model(kind)
            (model.to_wire()["member_count"], model.members[-1]["name"], len(model.members))
        """,
        ) == [401, "F400", 401]
    finally:
        ghidra.workspace.close(session.key, False)


def test_import_rehashes_replaced_binary_and_locates_only_once(ghidra, tmp_path):
    import hashlib
    import os
    from unittest.mock import patch

    source = tmp_path / "replace.bin"
    source.write_bytes(bytes(133))
    mtime_ns = source.stat().st_mtime_ns
    workspace = ghidra.workspace
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default"}
    # Restore descriptor lookup afterwards. Leaving a bound locate on the
    # instance makes copies of the backend resolve against the old settings.
    with patch.object(ghidra.backend, "locate", wraps=ghidra.backend.locate) as locate:
        first = open_session(workspace, source, **options)
        opened = {first.key}
        try:
            replacement = tmp_path / "new.bin"
            replacement.write_bytes(b"\x01" * source.stat().st_size)
            os.utime(replacement, ns=(mtime_ns, mtime_ns))
            replacement.replace(source)
            second = open_session(workspace, source, **options)
            opened.add(second.key)
            assert second is not first and first.key != second.key
            assert execute(second, "db.bytes(0, 4)") == "01010101"
            assert execute(first, "db.bytes(0, 4)") == "00000000"
            assert str(second.program.getExecutableSHA256()) == hashlib.sha256(source.read_bytes()).hexdigest()
            assert open_session(workspace, source, **options) is second
            assert locate.call_count == 3
        finally:
            for key in opened:
                workspace.close(key, False)


def test_explicit_analysis_checks_access_and_reports_borrowed_program(ghidra, tmp_path, monkeypatch):
    from dataclasses import replace

    from mecha_ghidra.runtime.jobs import Job
    from mecha_ghidra.runtime.operations import OperationLog

    workspace = ghidra.workspace
    binary = tmp_path / "analysis.bin"
    binary.write_bytes(b"\xc3" + bytes(136))
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default"}
    a = open_session(workspace, binary, **options)
    binary.write_bytes(b"\xc3" + bytes(137))
    b = open_session(workspace, binary, **options)
    log = OperationLog(None)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(b, "settings", replace(b.settings, read_only=True))
            assert (
                execute(
                    b,
                    """
                from mecha_ghidra.errors import MechaError
                try:
                    db.analyze(force=True)
                except MechaError as exc:
                    result = exc.code
            """,
                )
                == "READ_ONLY"
            )
        assert not ghidra.backend.describe(b.handle)["analyzed"]
        assert (
            execute(
                b,
                """
            tx = program.startTransaction("manual")
            try:
                db.analyze(force=True)
            except MechaError as exc:
                result = exc.code
            finally:
                program.endTransaction(tx, False)
        """,
            )
            == "OPEN_TRANSACTION"
        )
        assert not ghidra.backend.describe(b.handle)["analyzed"]
        job = Job("execute", a.key, journal=log)
        log.reserve(job.id, job.kind, "fingerprint", a.key)
        runner = a.execute(f"programs[{b.key!r}].analyze()", timeout=45, max_output_chars=1000)
        assert a.submit(job, runner, wait=5) and job.done.wait(60)
        assert job.result["status"] == "ok" and job.result["modified"] and job.result["unsaved"], job.result
        assert job.result["peer_unsaved"] == {b.key: True}
        assert log.receipt(job.id)["effects"] == [{"program": b.key, "kind": "analyze", "count": 1}]
    finally:
        log.close()
        workspace.close(a.key, False)
        workspace.close(b.key, False)


def test_sqlite_failure_does_not_hide_committed_edits_or_saves(ghidra, tmp_path):
    from mecha_ghidra.runtime.jobs import Job
    from mecha_ghidra.runtime.operations import OperationLog

    workspace = ghidra.workspace
    a, b = tmp_path / "log-source.bin", tmp_path / "log-target.bin"
    a.write_bytes(b"operation log caller")
    b.write_bytes(b"operation log other")
    options = {"language": "x86:LE:32:default", "loader": "BinaryLoader"}
    caller = open_session(workspace, a, **options)
    target = open_session(workspace, b, **options)
    log = OperationLog(tmp_path / "events.sqlite3")

    def observed(code, kind):
        job = Job("execute", caller.key, journal=log)
        assert log.reserve(job.id, job.kind, "fingerprint", caller.key)
        run = caller.execute(f"programs[{target.key!r}].{code}", timeout=10, max_output_chars=1000)
        assert caller.submit(job, run, wait=5) and job.done.wait(20)
        result = job.result
        assert result["status"] == "ok" and result["journal_error"], result
        assert result["effects"] == [{"program": target.key, "kind": kind, "count": 1}]
        assert log.receipt(job.id)["effects"] == result["effects"]
        return result

    try:
        log._connection().execute("CREATE TRIGGER fail BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'full'); END")
        edit = observed("set_comment(0, 'still here')", "comment")
        assert edit["unsaved"] and edit["modified"] and edit["changes"][0]["kind"] == "comment"
        observed("save()", "save")
        workspace.close(target.key, False)
        target = open_session(workspace, target.key)
        assert execute(target, "db.comments(0)") == {"eol": "still here"}
    finally:
        log.close()
        workspace.close(target.key, False)
        workspace.close(caller.key, False)


def test_cancel_during_multi_step_undo_stops_and_reports_completed_work(ghidra, tmp_path, monkeypatch):
    import threading

    from mecha_ghidra.runtime import headless

    source = tmp_path / "partial-undo.bin"
    source.write_bytes(b"undo cancellation test")
    session = open_session(ghidra.workspace, source, language="x86:LE:32:default", loader="BinaryLoader")
    first_done, resume = threading.Event(), threading.Event()
    undo = headless.undo_mecha_steps

    class PauseAfterUndo:
        def __getattr__(self, name):
            return getattr(session.program, name)

        def undo(self):
            session.program.undo()
            first_done.set()
            assert resume.wait(10)

    def pause(program, steps, **kwargs):
        assert program == session.program
        return undo(PauseAfterUndo(), steps, **kwargs)

    try:
        execute(session, "for i in range(3): db.set_comment(i, str(i))")
        monkeypatch.setattr(headless, "undo_mecha_steps", pause)
        job = session.workspace.jobs.create("execute", session.key)
        assert session.submit(job, session.execute("db.undo(3)", timeout=30, max_output_chars=1000), wait=2)
        assert first_done.wait(10) and job.cancel()
        resume.set()
        assert job.done.wait(10) and job.result["status"] == "cancelled", job.result
        assert job.result["changes"][0]["kind"] == "undo" and job.result["changes"][0]["count"] == 1
        assert execute(session, "[db.comments(i) for i in range(3)]") == [{"eol": "0"}, {"eol": "1"}, {}]
    finally:
        resume.set()
        ghidra.workspace.close(session.key, False)


@pytest.mark.parametrize("first_base,second_base", [(None, 0), (0, None)])
def test_zero_base_raw_reuses_saved_edits_and_rejects_ambiguous_imports(ghidra, tmp_path, first_base, second_base):
    workspace = ghidra.workspace
    source = tmp_path / f"zero-{first_base}.bin"
    source.write_bytes(f"zero base {first_base}".encode() + bytes(512))
    options = {"loader": "BinaryLoader", "language": "x86:LE:32:default", "compiler": "windows"}
    first = open_session(workspace, source, image_base=first_base, **options)
    key = first.key
    execute(first, "db.set_comment(0, 'preserve')")
    workspace.close(key, True)
    second = open_session(workspace, source, image_base=second_base, **options)
    try:
        assert second.key == key
        assert execute(second, "db.comments(0)") == {"eol": "preserve"}
        assert open_session(workspace, source, image_base=first_base, **options) is second
    finally:
        workspace.close(second.key, False)

    original = ghidra.backend.project.getProjectData().getFile(key)
    folder = original.getParent().createFolder(f"copy-{first_base}")
    copy = original.copyTo(folder, ghidra.backend.new_monitor(30))
    with pytest.raises(MechaError, match="AMBIGUOUS_IMPORT") as exc:
        ghidra.backend.locate(OpenSpec(str(source), image_base=second_base, **options))
    assert exc.value.details["candidates"] == sorted([key, str(copy.getPathname())])
    assert ghidra.backend.locate(OpenSpec(key, image_base=second_base, **options)).key == key


@pytest.mark.parametrize("versioned", [True, False])
def test_analysis_never_dirties_a_read_only_file(ghidra, tmp_path, versioned):
    workspace = ghidra.workspace
    source = tmp_path / f"readonly-{versioned}.bin"
    source.write_bytes(f"read only analysis {versioned}".encode())
    session = open_session(workspace, source, language="x86:LE:32:default", loader="BinaryLoader")
    key, domain_file = session.key, session.handle.domain_file
    workspace.close(key, False)
    if versioned:
        domain_file.addToVersionControl("unanalysed", False, ghidra.backend.new_monitor(30))
    else:
        domain_file.setReadOnly(True)
    try:
        default = workspace.start_open(OpenSpec(key))
        assert default.done.wait(30) and default.result["status"] == "ok", default.result
        assert default.result["analysis"] == "skipped" and not default.result["analyzed"]
        assert not default.result["unsaved"] and "hint" in default.result
        if versioned:
            assert "checkout" in default.result["hint"]
        session = workspace.resolve(key)
        explicit = workspace.start_open(OpenSpec(key, analyze=True))
        assert explicit.done.wait(30) and explicit.result["error"]["type"] == "READ_ONLY", explicit.result
        job = workspace.jobs.create("execute", key)
        runner = session.execute("db.analyze(force=True)", timeout=20, max_output_chars=1000)
        assert session.submit(job, runner, wait=5) and job.done.wait(30)
        assert job.result["error"]["type"] == "READ_ONLY" and not job.result["modified"], job.result
        assert not session.program.isChanged() and not workspace.card(session)["analyzed"]
        workspace.close(key, True)
        if versioned:
            assert domain_file.checkout(False, ghidra.backend.new_monitor(30))
    finally:
        if key in workspace.sessions:
            workspace.close(key, False)
        if not versioned:
            domain_file.setReadOnly(False)
