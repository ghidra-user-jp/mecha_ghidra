"""Opening and releasing real Programs in the presence of other owners."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from mecha_ghidra.errors import MechaError
from mecha_ghidra.runtime.backend import OpenSpec
from mecha_ghidra.runtime.jobs import Job
from tests.runtime.test_session_integrity import execute, open_session


@pytest.fixture
def raw(ghidra, tmp_path, request):
    workspace = ghidra.workspace
    binary = tmp_path / (request.node.name + ".bin")
    binary.write_bytes(bytes(64) + request.node.name.encode())
    session = open_session(workspace, binary, language="x86:LE:32:default", loader="BinaryLoader")
    try:
        yield session
    finally:
        if session.key in workspace.sessions:
            workspace.close(session.key, False)


def test_headless_save_as_expires_the_old_binding(raw):
    workspace, key, program = raw.workspace, raw.key, raw.program
    old = workspace.select(key)
    errors = execute(
        raw,
        """
from mecha_ghidra.errors import MechaError
new_file = program.getDomainFile().getParent().createFile("after-save-as.bin", program, monitor)
errors = []
for change in (lambda: db.set_comment(6, 'wrong target'), db.save):
    try:
        change()
    except MechaError as exc:
        errors.append(exc.code)
errors
""",
    )
    assert errors == ["PROGRAM_NOT_OPEN", "PROGRAM_NOT_OPEN"]
    with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
        workspace.resolve(key)
    raw._thread.join(5)
    assert not raw._thread.is_alive() and program.isClosed()
    for path in (key, "/after-save-as.bin"):
        reopened = open_session(workspace, path)
        try:
            with pytest.raises(MechaError, match="PROGRAM_NOT_OPEN"):
                workspace.validate(old)
            assert not execute(reopened, "db.comments(6)")
        finally:
            workspace.close(path, False)


def test_file_replaced_after_matching_hash_is_never_granted(raw, tmp_path):
    workspace, backend, key = raw.workspace, raw.backend, raw.key
    original = tmp_path / raw.name
    replacement = tmp_path / "different-file.bin"
    replacement.write_bytes(b"different" * 16)
    other = open_session(workspace, replacement, language="x86:LE:32:default", loader="BinaryLoader")
    workspace.close(other.key, False)
    workspace.close(key, False)
    previous = workspace.current
    locate = backend.locate

    def replace(spec, **kwargs):
        target = locate(spec, **kwargs)
        assert target.key == key and target.sha256 and target.file_id
        raw.handle.domain_file.setName("original-file.bin")
        other.handle.domain_file.setName(raw.name)
        return target

    with patch.object(backend, "locate", replace):
        job = workspace.start_open(OpenSpec(str(original), analyze=False), Job("open_program", None, owner="other"))
        assert job.done.wait(30) and job.result["error"]["type"] == "PROGRAM_CHANGED", job.result
    assert key not in workspace.sessions and workspace.current == previous
    assert key not in workspace.visible_keys("other")


def test_changed_program_hash_after_open_releases_the_consumer(raw, tmp_path, monkeypatch):
    from mecha_ghidra.runtime import headless

    workspace, key = raw.workspace, raw.key
    workspace.close(key, False)
    open_domain_program = headless.open_domain_program
    captured = []

    def change_digest(*args):
        program, version = open_domain_program(*args)
        captured.append(program)
        transaction = program.startTransaction("change digest before grant")
        try:
            program.setExecutableSHA256("0" * 64)
        finally:
            program.endTransaction(transaction, True)
        return program, version

    monkeypatch.setattr(headless, "open_domain_program", change_digest)
    job = workspace.start_open(OpenSpec(str(tmp_path / raw.name), analyze=False))
    assert job.done.wait(30) and job.result["error"]["type"] == "PROGRAM_CHANGED", job.result
    assert key not in workspace.sessions and captured[0].isClosed()


@pytest.mark.parametrize(
    "options",
    [
        {"language": "x86:LE:64:default"},
        {"loader": "GzfLoader", "language": "x86:LE:64:default"},
        {"language": "x86:LE:32:default", "compiler": "gcc"},
        {"compiler": "gcc"},
    ],
)
def test_packed_import_rejects_ignored_options_before_save(raw, tmp_path, options):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    archive = tmp_path / "mismatch.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    workspace = raw.workspace
    before = raw.backend.project_files()
    for _ in range(2):
        job = workspace.start_open(OpenSpec(str(archive), analyze=False, **options))
        assert job.done.wait(30) and job.result["status"] == "error", job.result
        assert job.result["error"]["type"] == "IMPORT_OPTIONS_MISMATCH", job.result
        assert workspace.current == raw.key and raw.backend.project_files() == before


def test_explicit_raw_copy_does_not_override_archive_detection(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    archive = tmp_path / "raw-and-packed.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    workspace = raw.workspace
    binary = open_session(workspace, archive, loader="BinaryLoader", language="x86:LE:32:default")
    try:
        restored = open_session(workspace, archive, compiler="windows")
        try:
            assert restored.key != binary.key
            assert restored.program.getExecutableSHA256() == raw.program.getExecutableSHA256()
            assert open_session(workspace, archive) is restored
        finally:
            workspace.close(restored.key, False)
    finally:
        workspace.close(binary.key, False)


def test_packed_raw_partial_layout_uses_the_actual_base_and_entry(ghidra, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    workspace = ghidra.workspace
    source = tmp_path / "packed-layout.bin"
    source.write_bytes(bytes(128) + b"packed layout")
    archive = tmp_path / "layout.gzf"
    original = open_session(
        workspace, source, language="x86:LE:32:default", loader="BinaryLoader", image_base=0x1000, entry_point=0x1008
    )
    try:
        original.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    finally:
        workspace.close(original.key, False)
    cases = [
        ({"image_base": 0x2000}, "0x2000", "0x2008"),
        ({"entry_point": 0x1010}, "0x1000", "0x1010"),
        ({"image_base": 0x2000, "entry_point": 0x2010}, "0x2000", "0x2010"),
        ({}, "0x1000", "0x1008"),
    ]
    keys = []
    for _ in range(2):
        for index, (opts, base, entry) in enumerate(cases):
            session = open_session(workspace, archive, **opts)
            try:
                card = workspace.card(session)
                assert (card["image_base"], card.get("entry_point")) == (base, entry)
                if index == len(keys):
                    assert session.key not in keys
                    keys.append(session.key)
                else:
                    assert session.key == keys[index] and not session.handle.imported
                assert open_session(workspace, session.key, **opts) is session
            finally:
                workspace.close(session.key, False)


def test_legacy_archive_layout_is_not_a_wildcard(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    workspace = raw.workspace
    archive = tmp_path / "legacy.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    legacy = open_session(workspace, archive, image_base=0x10, entry_point=0x20)
    try:
        execute(
            legacy,
            """
            db.write("legacy copy", lambda: program.getOptions(program.PROGRAM_INFO).removeOption("Mecha GZF Layout"))
            db.set_comment(0x20, "saved on legacy copy")
        """,
        )
    finally:
        workspace.close(legacy.key, True)
    for options in ({}, {"image_base": 0x10}, {"entry_point": 0x20}):
        session = open_session(workspace, archive, **options)
        try:
            assert session.key != legacy.key
            card = workspace.card(session)
            assert card["image_base"] == hex(options.get("image_base", 0))
            assert card.get("entry_point") == ("0x20" if options.get("entry_point") else None)
            assert open_session(workspace, archive, **options) is session
        finally:
            workspace.close(session.key, False)
    reopened = open_session(workspace, legacy.key)
    try:
        assert execute(reopened, "db.comments(0x20)") == {"eol": "saved on legacy copy"}
    finally:
        workspace.close(reopened.key, False)


def test_sparse_archive_layout_is_checked_on_import_and_reuse(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    workspace = raw.workspace
    execute(
        raw,
        """
        memory = program.getMemory()
        block = memory.getBlock(program.getImageBase())
        db.write("move block", lambda: memory.moveBlock(block, db.address(0x1000), monitor))
    """,
    )
    archive = tmp_path / "sparse.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    before = raw.backend.project_files()
    failed = workspace.start_open(OpenSpec(str(archive), analyze=False, entry_point=8))
    assert failed.done.wait(30) and failed.result["status"] == "error"
    assert raw.backend.project_files() == before
    for options in ({"entry_point": 0x1008}, {"image_base": 0x2000}):
        first = open_session(workspace, archive, **options)
        workspace.close(first.key, False)
        again = open_session(workspace, archive, **options)
        try:
            assert again.key == first.key and not again.handle.imported
            assert again.program.getMinAddress().getOffset() == options.get("image_base", 0) + 0x1000
            assert open_session(workspace, again.key, **options) is again
            execute(
                again,
                """
                memory = program.getMemory()
                block = memory.getBlock(program.getMinAddress())
                db.write("move again", lambda: memory.moveBlock(block, db.address(0x5000), monitor))
            """,
            )
            changed = workspace.start_open(OpenSpec(str(archive), analyze=False, **options))
            assert changed.done.wait(30) and changed.result["error"]["type"] == "IMPORT_OPTIONS_MISMATCH"
        finally:
            workspace.close(again.key, False)
    assert len(raw.backend.project_files()) == len(before) + 2


def test_program_list_skips_entry_points_but_preserves_summary(raw):
    from unittest.mock import Mock

    program = raw.program
    raw.handle.program = Mock(wraps=program)
    try:
        rows = raw.workspace.list()["programs"]
        row = next(row for row in rows if row["program"] == raw.key)
        raw.handle.program.getSymbolTable.assert_not_called()
    finally:
        raw.handle.program = program
    card = raw.workspace.card(raw)
    for field in ("format", "language", "function_count", "analyzed", "unsaved"):
        assert row[field] == card[field]


def test_packed_program_keeps_the_original_executable_digest(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    archive = tmp_path / "restored.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    restored = open_session(raw.workspace, archive)
    try:
        assert restored is not raw
        assert restored.program.getExecutableSHA256() == raw.program.getExecutableSHA256()
        assert open_session(raw.workspace, archive) is restored
        # The unarchived binary still identifies its own project file.
        assert open_session(raw.workspace, tmp_path / raw.name) is raw
        execute(restored, "db.set_comment(4, 'after restore')")
    finally:
        raw.workspace.close(restored.key, True)
    reopened = open_session(raw.workspace, archive, loader="GzfLoader")
    try:
        assert reopened.key == restored.key and not reopened.handle.imported
        assert execute(reopened, "db.comments(4)") == {"eol": "after restore"}
    finally:
        raw.workspace.close(reopened.key, False)


def test_packed_program_reuses_only_the_exact_archive(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    workspace = raw.workspace
    keys = []
    for i in (1, 2):
        archive = tmp_path / f"copy-{i}.gzf"
        execute(raw, f"db.set_comment(8, 'archive {i}')")
        raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
        restored = open_session(workspace, archive)
        try:
            assert execute(restored, "db.comments(8)") == {"eol": f"archive {i}"}
            keys.append(restored.key)
        finally:
            workspace.close(restored.key, False)
    assert keys[0] != keys[1]
    root = raw.backend._project_data().getRootFolder()
    copy = restored.handle.domain_file.copyTo(root.createFolder("copies"), TaskMonitor.DUMMY)
    job = workspace.start_open(OpenSpec(str(archive), analyze=False))
    assert job.done.wait(30) and job.result["status"] == "error", job.result
    assert job.result["error"]["type"] == "AMBIGUOUS_IMPORT"
    assert sorted(job.result["error"]["details"]["candidates"]) == sorted((keys[1], str(copy.getPathname())))


def test_packed_program_rechecks_archive_identity_before_reuse(raw, tmp_path):
    from ghidra.util.task import TaskMonitor
    from java.io import File

    archive = tmp_path / "modified.gzf"
    raw.program.saveToPackedFile(File(str(archive)), TaskMonitor.DUMMY)
    restored = open_session(raw.workspace, archive)
    try:
        execute(
            restored,
            """db.write('change identity', lambda:
            program.getOptions(program.PROGRAM_INFO).setString('Mecha GZF SHA256', 'changed'))""",
        )
        job = raw.workspace.start_open(OpenSpec(str(archive), analyze=False))
        assert job.done.wait(30) and job.result["status"] == "error", job.result
        assert job.result["error"]["type"] == "PROGRAM_CHANGED"
    finally:
        raw.workspace.close(restored.key, False)


def test_new_import_must_still_match_the_bytes_used_for_lookup(raw, tmp_path):
    from mecha_ghidra.runtime import headless

    workspace, backend = raw.workspace, raw.backend
    source = tmp_path / "rebuilt.bin"
    source.write_bytes(b"first build" * 32)
    spec = OpenSpec(str(source), analyze=False, language="x86:LE:32:default", loader="BinaryLoader")
    before = backend.project_files()
    digest = headless.file_sha256

    def rebuild(path, **kwargs):
        value = digest(path, **kwargs)
        # A concurrent build replaced the source with an existing program
        # just after we looked for a duplicate of its earlier contents.
        source.write_bytes((tmp_path / raw.name).read_bytes())
        return value

    with patch.object(headless, "file_sha256", rebuild):
        job = workspace.start_open(spec, Job("open_program", None, owner="importer"))
        assert job.done.wait(30) and job.result["error"]["type"] == "PROGRAM_CHANGED", job.result
    assert backend.project_files() == before
    assert open_session(workspace, source, language=spec.language, loader=spec.loader) is raw


def test_new_import_checks_for_a_rebuild_during_load(raw, tmp_path):
    from mecha_ghidra.runtime import headless

    source = tmp_path / "rebuilt-during-load.bin"
    source.write_bytes(b"old version" * 16)
    spec = OpenSpec(str(source), analyze=False, language="x86:LE:32:default", loader="BinaryLoader")
    before = raw.backend.project_files()
    digest = headless.file_sha256
    calls = 0

    def rebuild(path, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            source.write_bytes(b"new version" * 16)
        return digest(path, **kwargs)

    with patch.object(headless, "file_sha256", rebuild):
        job = raw.workspace.start_open(spec)
        assert job.done.wait(30) and job.result["error"]["type"] == "PROGRAM_CHANGED", job.result
    assert raw.backend.project_files() == before


def test_raw_image_cannot_be_reused_after_moving_its_first_block(raw, tmp_path):
    execute(
        raw,
        """
memory = program.getMemory()
block = memory.getBlock(program.getImageBase())
db.write("move block", lambda: memory.moveBlock(block, db.address(0x1000), monitor))
""",
    )
    assert raw.program.getImageBase().getOffset() == 0
    spec = OpenSpec(str(tmp_path / raw.name), analyze=False, image_base=0)
    job = raw.workspace.start_open(spec)
    assert job.done.wait(30) and job.result["error"]["type"] == "IMPORT_OPTIONS_MISMATCH", job.result


@pytest.mark.parametrize("saved", [False, True])
def test_rebased_raw_image_checks_the_live_layout_and_entry(ghidra, tmp_path, saved):
    workspace = ghidra.workspace
    source = tmp_path / f"relocated-{saved}.bin"
    source.write_bytes(b"\xc3" * 128 + source.name.encode())
    options = dict(language="x86:LE:32:default", loader="BinaryLoader", image_base=0, entry_point=32)
    session = open_session(workspace, source, **options)
    key = session.key
    try:
        execute(
            session,
            "db.functions.create(32, 'entry')\ndb.write('move', lambda: program.setImageBase(db.address(16), True))",
        )
        if saved:
            workspace.close(key, True)
        for path in (str(source), key):
            job = workspace.start_open(OpenSpec(path, analyze=False, **options))
            assert job.done.wait(30) and job.result["error"]["type"] == "IMPORT_OPTIONS_MISMATCH", job.result
        session = open_session(workspace, key)
        card = workspace.card(session)
        assert card["image_base"] == "0x10"
        assert card["entry_point"] == "0x30" and card["entry_points"] == ["entry@0x30"]
        execute(
            session, "db.write('remove entry',lambda:program.getSymbolTable().removeExternalEntryPoint(db.address(48)))"
        )
        assert "entry_point" not in workspace.card(session)
    finally:
        if key in workspace.sessions:
            workspace.close(key, False)


def test_reopen_analysis_cannot_join_the_owners_transaction(raw):
    execute(
        raw,
        """
from ghidra.program.model.listing import CommentType
tx = program.startTransaction('owner edit')
program.getListing().setComment(db.address(8), CommentType.EOL, 'first client')
""",
    )
    try:
        job = raw.workspace.start_open(OpenSpec(raw.key, analyze=True), Job("open_program", raw.key, owner="second"))
        assert job.done.wait(60) and job.result["error"]["type"] == "OPEN_TRANSACTION", job.result
        assert [str(name) for name in raw.program.getCurrentTransactionInfo().getOpenSubTransactions()] == [
            "owner edit"
        ]
    finally:
        execute(raw, "program.endTransaction(tx, True)")
    assert execute(raw, "db.comments(8)") == {"eol": "first client"}
    assert not raw.backend.describe(raw.handle)["analyzed"]


def test_headless_release_does_not_claim_discard_with_another_consumer(raw):
    from java.lang import Object

    extra, program = Object(), raw.program
    assert program.addConsumer(extra)
    try:
        execute(raw, "db.set_comment(4, 'still here')")
        result = raw.workspace.close(raw.key, False)
        assert result["unsaved"] and not result["saved"] and "discarded" not in result["note"]
        reopened = open_session(raw.workspace, raw.key)
        assert execute(reopened, "db.comments(4)") == {"eol": "still here"}
    finally:
        program.release(extra)


def test_failed_first_analysis_releases_read_only_program(raw, monkeypatch):
    workspace, key, file = raw.workspace, raw.key, raw.handle.domain_file
    workspace.close(key, False)
    file.setReadOnly(True)
    captured = []
    analyze = raw.backend.analyze

    def observe(handle, monitor):
        captured.append(workspace.sessions[key])
        return analyze(handle, monitor)

    try:
        monkeypatch.setattr(raw.backend, "analyze", observe)
        job = workspace.start_open(OpenSpec(key, analyze=True), Job("open_program", key, owner="client"))
        assert job.done.wait(30) and job.result["error"]["type"] == "READ_ONLY", job.result
        assert key not in workspace.sessions
        failed = captured[0]
        failed._thread.join(5)
        assert not failed._thread.is_alive() and failed.program.isClosed()
    finally:
        file.setReadOnly(False)
