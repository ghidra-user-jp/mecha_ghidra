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
