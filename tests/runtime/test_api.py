"""The db API against Ghidra 12.2 and the bundled WinHelloCPP.exe (PE32, MSVC 2005)."""

from __future__ import annotations

WINDOW = "FUN_00401040"  # creates the main window: CreateWindowExA, ShowWindow, UpdateWindow


def test_open_card(opened):
    assert opened["program"] == "/WinHelloCPP.exe" and opened["imported"] is True
    assert opened["format"] == "Portable Executable (PE)" and opened["language"] == "x86:LE:32:default"
    assert opened["analysis"] == "completed" and opened["analyzed"] is True
    assert opened["function_count"] > 200 and opened["entry_points"] == ["entry@0x401e46"]
    assert len(opened["sha256"]) == 64


def test_info_segments_entry_points(value):
    info = value("db.info")
    assert info["name"] == "WinHelloCPP.exe" and info["image_base"] == "0x400000" and info["analyzed"] is True
    names = [segment["name"] for segment in value("db.segments")]
    assert {".text", ".rdata", ".data"} <= set(names)
    assert value("[f.name for f in db.entry_points]") == ["entry"]


def test_functions_collection(value):
    count, iterated, in_info = value("len(db.functions), sum(1 for _ in db.functions), db.info.function_count")
    assert count == iterated == in_info > 200
    assert value(f"'{WINDOW}' in db.functions, 'no_such_fn' in db.functions, 0x401040 in db.functions") == [
        True,
        False,
        True,
    ]
    found = value("[f.name for f in db.functions.find('^_?printf$')]")
    assert "_printf" in found
    assert value("db.functions.containing(0x401050).name") == WINDOW
    assert value("db.functions.containing(0x400000)") is None
    function = value(f"db.function('{WINDOW}')")
    assert function["address"] == "0x401040" and function["size"] == 88 and "HINSTANCE" in function["signature"]
    assert (
        value("[db.function(r).name for r in (0x401040, '0x401040', '401040', db.address(0x401044))]") == [WINDOW] * 4
    )


def test_decompile_one_and_many(value):
    code = value(f"db.decompile('{WINDOW}')")
    assert "CreateWindowExA" in code and "ShowWindow" in code
    many = value(f"db.decompile(['{WINDOW}', 0x401000, 'GetModuleHandleA'])")
    assert set(many) == {WINDOW, "FUN_00401000", "GetModuleHandleA"}
    assert "CreateWindowExA" in many[WINDOW]
    assert "DECOMPILE_FAILED" in many["GetModuleHandleA"]  # an import has no body: noted in place, not raised
    assert value(f"db.function('{WINDOW}').decompile() == db.decompile('{WINDOW}')") is True


def test_disassemble(value):
    whole = value(f"db.disassemble('{WINDOW}')")
    assert whole[0] == "0x401040: MOV EAX,dword ptr [ESP + 0x4]" and len(whole) == 30
    assert value("db.disassemble(0x401040, 2)") == whole[:2]
    assert len(value("db.disassemble(0x401044)")) == 32
    first = value(f"i = db.function('{WINDOW}').disassemble()[0]\n(i.address, i.mnemonic, i.bytes)")
    assert first == [0x401040, "MOV", "8b442404"]


def test_calls_and_callgraph(value):
    assert value(f"[f.name for f in db.function('{WINDOW}').callees]") == [
        "CreateWindowExA",
        "ShowWindow",
        "UpdateWindow",
    ]
    assert value(f"[f.name for f in db.function('{WINDOW}').callers]") == ["FUN_004014e0"]
    assert value(f"db.callgraph('{WINDOW}', depth=1)") == {WINDOW: ["CreateWindowExA", "ShowWindow", "UpdateWindow"]}
    callers = value(f"db.callgraph('{WINDOW}', depth=2, direction='callers')")
    assert callers[WINDOW] == ["FUN_004014e0"] and "FUN_004014e0" in callers


def test_xrefs_to_an_import_are_call_sites(value):
    sites = value("db.xrefs_to('GetModuleHandleA')")
    assert len(sites) == 6 and all(site["is_call"] for site in sites)
    assert {site["function"] for site in sites} >= {"__mtinit", "__encode_pointer"}
    assert len({site["from_address"] for site in sites}) == 6  # one entry per call site
    grouped = value("{n: sorted({x.function for x in db.xrefs_to(n)}) for n in ['CreateWindowExA', 'ExitProcess']}")
    assert grouped == {"CreateWindowExA": [WINDOW], "ExitProcess": ["___crtExitProcess"]}
    assert len(value("db.xrefs_to(['CreateWindowExA', 'ExitProcess'])")) >= 2


def test_xrefs_to_a_function_and_from_a_function(value):
    to_window = value(f"db.xrefs_to('{WINDOW}')")
    assert [(x["function"], x["type"]) for x in to_window] == [("FUN_004014e0", "UNCONDITIONAL_CALL")]
    outgoing = value(f"db.xrefs_from('{WINDOW}')")
    targets = {x.get("target") for x in outgoing}
    assert "USER32.DLL::CreateWindowExA" in targets and "DAT_0040f064" in targets
    assert all(not str(x["to_address"]).startswith("Stack") for x in outgoing)
    assert all(x["function"] == WINDOW for x in outgoing)


def test_strings_and_their_users(value):
    strings = value("db.strings('winhello', xrefs=True)")
    by_value = {s["value"]: s for s in strings}
    assert by_value["WinHello"]["xrefs"][0]["function"] == "FUN_004014e0"
    assert any(s["value"].endswith("WinHello.pdb") for s in strings)
    assert value("len(db.strings(limit=7))") == 7
    assert value("all(len(s.value) >= 12 for s in db.strings(min_length=12))") is True
    assert value("[s.value for s in db.strings('[')]") is not None  # an invalid regex is matched literally
    used = value("[s.value for s in db.function('FUN_004014e0').strings()]")
    assert "WinHello" in used


def test_symbols_imports_exports(value):
    imports = value("db.imports('Module')")
    assert [(s["name"], s["library"]) for s in imports] == [
        ("GetModuleFileNameA", "KERNEL32.DLL"),
        ("GetModuleHandleA", "KERNEL32.DLL"),
    ]
    assert value("[s.name for s in db.exports()]") == ["entry"]
    assert "entry" in value("[s.name for s in db.symbols('^entry$')]")
    assert value("len(db.symbols(limit=5))") == 5


def test_memory(value):
    assert value("db.bytes(db.info.image_base, 2)") == "4d5a"
    assert value("db.read_int(0x400000, 2), db.read_int('0x400000', 2, signed=True)") == [0x5A4D, 0x5A4D]
    assert value("db.read_cstring(0x40b1dc)") == "bad allocation"
    assert value("db.search_bytes('4d 5a ?? 00', limit=3)") == [0x400000]
    assert value("db.search_bytes(b'bad allocation')") == [0x40B1DC]
    assert 0x40B1DC in value("db.search_text('bad allocation')")
    assert value("db.search_text('WinHello')")  # found as UTF-16 too
    data = value("db.data_at(0x40b1dc)")
    assert data["type"].startswith("char") or data["type"] == "string"
    assert value("db.data_at(0x401041)") is None
    assert value("str(db.address('entry')), str(db.address(0x401040))") == ["00401e46", "00401040"]


def test_types(value):
    assert value("db.types.get('int')") == {"name": "int", "path": "/int", "size": 4, "kind": "builtin"}
    header = value("db.types.get('IMAGE_DOS_HEADER')")
    assert header["kind"] == "struct" and header["size"] == 64 or header["members"][0]["name"] == "e_magic"
    assert value("db.types.get('char *')")["kind"] == "pointer"
    assert value("db.types.get('no_such_type_anywhere')") is None
    assert "IMAGE_DOS_HEADER" in value("[t.name for t in db.types.find('IMAGE_DOS')]")


def test_variables_and_high_function(value):
    variables = value(f"db.function('{WINDOW}').variables()")
    assert [(v["name"], v["kind"]) for v in variables[:2]] == [("param_1", "param"), ("param_2", "param")]
    assert value(f"db.function('{WINDOW}').high_function().getFunction().getName()") == WINDOW


def test_raw_ghidra_access(value):
    assert value("program is currentProgram and program.getName() == db.info.name") is True
    assert value("flat.getFunctionAt(flat.toAddr(0x401040)).getName()") == WINDOW
    assert value("from ghidra.program.model.symbol import SourceType\nstr(SourceType.USER_DEFINED)") == "USER_DEFINED"
    assert value("monitor.isCancelled()") is False
    raw = value(
        f"f = db.function('{WINDOW}').raw\n[f, f.getEntryPoint(), f.getBody(), program.getListing().getInstructionAt(f.getEntryPoint())]"
    )
    assert raw[0]["name"] == WINDOW and raw[1] == "0x401040" and raw[2] == [["0x401040", "0x401097"]]
    assert raw[3] == "0x401040: MOV EAX,dword ptr [ESP + 0x4]"


def test_not_found_errors_offer_similar_names(run):
    error = run("db.function('CreateWindow')")["error"]
    assert error["type"] == "FUNCTION_NOT_FOUND" and "CreateWindowExA" in error["hints"][0]
    assert run("db.address('zz_not_a_symbol')")["error"]["type"] == "SYMBOL_NOT_FOUND"
    assert run("db.bytes(0x100, 4)")["error"]["type"] == "MEMORY_UNREADABLE"
    assert run("db.search_bytes('zz')")["error"]["type"] == "BAD_PATTERN"
    assert run("db.callgraph('entry', direction='sideways')")["error"]["type"] == "BAD_DIRECTION"


def test_hints_on_real_objects(run):
    assert run(f"db.function('{WINDOW}').addr")["error"]["hints"] == ["Did you mean: .address?"]
    java = run(f"db.function('{WINDOW}').raw.get_entry_point()")["error"]
    assert ".getEntryPoint" in java["hints"][0]
    overload = run("program.getFunctionManager().getFunctionAt(0x401040)")["error"]
    assert any("db.address" in hint for hint in overload["hints"])
    assert "flat.getFunctionAt" in run("getFunctionAt(1)")["error"]["hints"][0]


def test_timeout_and_cancel_inside_ghidra(run, value):
    import time

    started = time.monotonic()
    result = run("n = 0\nwhile True:\n    for f in db.functions:\n        n += 1\n        f.decompile()", timeout=1.5)
    assert result["status"] == "timeout" and time.monotonic() - started < 15
    assert value("n") > 0
    assert "CreateWindowExA" in value(f"db.decompile('{WINDOW}')")  # the decompiler still works afterwards
    sleeping = run("from java.lang import Thread\nThread.sleep(60000)", timeout=1.0)
    assert sleeping["status"] == "timeout"
    assert value("'still usable'") == "still usable"


def test_truncation_keeps_the_full_value(run, value):
    result = run("[f.name for f in db.functions]", max_output_chars=500)
    assert result["truncated"]["total_items"] > 200 and result["truncated"]["shown_items"] < 60
    assert value("len(_)") == result["truncated"]["total_items"]
    code = run("db.decompile([f for f in db.functions][:30])", max_output_chars=2000)
    assert code["truncated"]["kind"] == "dict" and code["truncated"]["omitted_keys"]
