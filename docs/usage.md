[English](usage.md) | [日本語](usage.ja.md) · [README](../README.md)

# Getting started

<a id="requirements"></a>

## Requirements

| Item | Needed |
| --- | --- |
| Python | 3.10 or later |
| Package manager | [uv](https://docs.astral.sh/uv/getting-started/installation/) |
| Ghidra | 12.2, with the native decompiler for your OS and CPU |
| Java | JDK 25 or later (what Ghidra 12.2 requires) |
| MCP client | One that speaks stdio or Streamable HTTP |

The Ghidra version this repository builds for is pinned in [ghidra_release.env](../scripts/ghidra_release.env).

<a id="native-decompiler-artifacts"></a>

### Native decompiler

The official Ghidra 12.2 ZIP has no native decompiler for Linux ARM64 or for macOS. Take one of these from the [Mecha Ghidra releases](https://github.com/ghidra-user-jp/mecha_ghidra/releases):

| Asset | Use |
| --- | --- |
| `ghidra_12.2_decompiler_natives_all.zip` | A complete Ghidra with the native files added |
| `ghidra_decompiler_natives_all.zip` | The native files alone, to unpack into an existing Ghidra 12.2 |

The files go to `Ghidra/Features/Decompiler/os/{linux_arm_64,mac_arm_64,mac_x86_64}/` (`decompile` and `sleigh`). `mecha_ghidra doctor` reports whether the one for this machine is present. To build them yourself see [Native builds](development.md#native-builds).

<a id="local-setup"></a>

## Local setup

```bash
git clone https://github.com/ghidra-user-jp/mecha_ghidra.git
cd mecha_ghidra
uv sync
export GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra_12.2_PUBLIC
uv run mecha_ghidra doctor
```

`doctor` checks the Ghidra version, the JDK that `JAVA_HOME` points at, the native decompiler and the javadoc archive that `search` indexes. It does not start Ghidra.

Start the server over stdio (the client starts it) or over HTTP (you start it):

```bash
uv run mecha_ghidra --transport stdio
uv run mecha_ghidra --transport http --port 8081
```

Without `--project-location` the server keeps its Ghidra project in `~/.mecha_ghidra/projects`. A project can be open in one process only: a second server on the same project stops at start-up with an error that says so. Give it another `--project-name`.

<a id="clients"></a>

## Connecting a client

**Codex** (`~/.codex/config.toml`), HTTP or stdio:

```toml
[mcp_servers.mecha_ghidra]
url = "http://127.0.0.1:8081/mcp"
```

```toml
[mcp_servers.mecha_ghidra]
command = "uv"
args = ["--directory", "/absolute/path/to/mecha_ghidra", "run", "mecha_ghidra", "--transport", "stdio"]
env = { GHIDRA_INSTALL_DIR = "/absolute/path/to/ghidra_12.2_PUBLIC", JAVA_HOME = "/absolute/path/to/jdk-25" }
```

**Claude Code**:

```bash
claude mcp add --transport http mecha_ghidra http://127.0.0.1:8081/mcp
```

**OpenCode v2 (HTTP)**. Start Mecha Ghidra on port 8081, then add this configuration to `opencode.jsonc` in your OpenCode project.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mecha_ghidra": {
        "type": "remote",
        "url": "http://127.0.0.1:8081/mcp",
        "oauth": false,
        "timeout": {
          "startup": 120000,
          "catalog": 120000,
          "execution": 120000
        }
      }
    }
  }
}
```

Run `opencode mcp list` from the project to check the connection. The example allows 120 seconds each for startup, catalog requests and tool execution. [OpenCode MCP configuration](https://opencode.ai/docs/mcp-servers/#timeouts)

Clients pass a minimal environment to a stdio server, so set `GHIDRA_INSTALL_DIR` (and `JAVA_HOME` if the JDK is not the system default) in the client's configuration.

Calls still running at the reply deadline (45 s by default) return `status: "running"` with a `job_id`. See [Long calls](#long-calls).

<a id="first-analysis"></a>

## First analysis

1. `open_program` with a file path imports the file, runs Ghidra's auto-analysis, saves, and returns the program's facts. A matching SHA-256 reuses an existing import when it also matches the requested language, compiler and loader. If multiple programs match, `AMBIGUOUS_IMPORT` lists up to ten candidates. Open the desired copy by its project path. To import a different variant, pass the original file path and the desired options.

   When restoring a `.gzf` file, the server records the archive’s SHA-256 separately from the original executable’s digest. Opening the same archive again reuses the restored program, including your edits. The `sha256` field still identifies the original executable. For older copies without a recorded archive digest, use the project path.

   ```json
   {"path": "/samples/sample.exe"}
   ```

   ```json
   {"status": "ok", "program": "/sample.exe", "format": "Portable Executable (PE)", "language": "x86:LE:32:default",
    "function_count": 296, "analyzed": true, "entry_points": ["entry@0x401e46"], "analysis": "completed", "imported": true}
   ```

2. `execute` runs Python against it. The `db` API is listed in the tool's description.

   ```python
   {
       name: sorted({x.function for x in db.xrefs_to(name) if x.function})
       for name in ["CreateFileW", "WriteFile", "connect"]
       if name in [s.name for s in db.imports()]
   }
   ```

3. `search` answers "how do I…" with the matching `db` method, a recipe, or the Ghidra class.

## How `execute` behaves

**Names.** `db` (the API), `program` / `currentProgram` (Ghidra's `Program`), `flat` (`FlatProgramAPI`), `monitor` (the call's `TaskMonitor`), `programs` (the `db` of every open program), `search(query)`, and `_` (the previous result). `from ghidra… import …` works. Variables, imports and functions persist per client lease and program.

Accessing another program through `programs[name]` reserves it until this snippet finishes. If another call already holds that program, the access raises `BUSY`. Retry once that call finishes. Apply db edits on the execute thread or inside its `db.write` callback. A worker thread can compute values and return them to that thread for editing. A project path with a folder selects that exact program.

**Result.** The last expression supplies the value. If there is no final expression, the server uses the variable `result`. The server releases this reserved name at the end of each call. Use another variable to keep the value. The `stdout` field contains printed output. Models become JSON objects, Ghidra objects become short summaries, and unknown types become tagged strings. Lone surrogates appear as escapes such as `\udcff`.

**References.** Most model addresses are integers in Python and hex strings in results. Addresses in multiple memory spaces retain their qualifiers, such as `CODE:0020` and `EXTMEM:0020`. Pass these strings directly to methods such as `db.address`. Use functions, symbols and cross-references (`Xref`) with their original program’s `db`. Another program rejects them with `PROGRAM_MISMATCH`. A raw reference whose owner cannot be checked raises `BAD_REFERENCE`. Pass the `Xref` model or specify the address explicitly with `xref.raw.getFromAddress()` or `xref.raw.getToAddress()`. To rename a secondary label, pass its unique name or its `Symbol` to `db.rename`. When a name matches more than one label or function, `AMBIGUOUS_SYMBOL` lists up to six candidates in `details.candidates`. Pass a fully qualified name, a `Symbol` or an address. A valid address with a space qualifier or a `0x` prefix takes priority over a name. A reference to a deleted or replaced symbol, function, defined string (`String`), data item (`Data`) or instruction (`Instruction`) raises `STALE_REFERENCE`. Look it up again after changing types or using Undo. The name in a prototype passed to `function.set_signature` applies even to a previously renamed function.

`db.read_int` reports `MEMORY_UNREADABLE` if it cannot read the full width. Use `db.bytes` for a partial read. `db.disassemble` returns an empty list for a nonpositive count. With no count, it returns the whole function at an entry point and up to 32 instructions elsewhere. `db.xrefs_to` counts each reference once when the requested data ranges overlap, including a structure and its string fields. Separate operands remain distinct. `db.xrefs_from` keeps the exact offset within data and uses the start of the instruction for a location inside an instruction. An explicitly associated symbol takes priority over the primary symbol in `Xref.target`. The labels in `db.callgraph` distinguish duplicate function names with `name@address`.

**Size.** When the result exceeds `max_output_chars` (default 24,000 characters), the server displays a prefix of a list or part of a dictionary. The list of omitted keys also has a size limit. You can slice or filter the original list or dictionary in `_` on the next call.

The server collects up to 200,000 items per iterator. If more exist, `truncated` includes `iteration_limit` and `has_more`. For an iterator returned directly, `kept_items` counts the items retained. The converted prefix stays in `_`. Recreate and slice the source to get later items. A directly returned `range` stays available in full in `_`.

For iterators inside lists or dictionaries, `_` also retains the items collected. At the iteration limit the server explicitly closes Python generators returned directly or through the built-in `map`, `filter`, `zip` and `enumerate` adapters. An exception during iteration or an explicit close fails the execution. If both the snippet and cleanup fail, the response preserves the original error and adds the cleanup diagnostic to `error.hints`. Custom wrappers and `itertools` can hide a generator. Exceptions during implicit cleanup inside those wrappers may only appear on stderr.

Conversion checks the execution deadline and cancellation before applying the display limit. Across a single result, including nested containers, the server converts up to 1,000,000 values and 67,108,864 text characters, including hexadecimal byte strings and the expanded length of escaped invalid characters. Repeated strings count once per occurrence. At depth 12 the server shows the type of a container, such as `<list (max depth)>`, and omits its contents. Exceeding either limit returns `RESULT_TOO_LARGE` and leaves `_` unchanged. Keep large data in a named variable and return a slice such as `rows[:100]`. Check `changes` before repeating an edit that ran before conversion failed.

If two dictionary keys have the same JSON name, the server returns `RESULT_KEY_COLLISION`. Return a list of key-value pairs to keep all entries. Integers over 2,048 bits use hexadecimal strings. An integer too large to display uses a hexadecimal prefix. When returning an integer directly, `_` retains the original number.

**Errors.** A failure is a result with `status: "error"`: the traceback of your code only, the Java exception if there was one, and hints. Ordinary variables assigned before the failure persist. The server converts `details` to JSON when the error occurs, so later edits to those variables leave the job record unchanged. The server refuses `db` edits while formatting errors. If conversion fails, the response omits the details and keeps the original error and committed changes.

<a id="long-calls"></a>

**Long calls.** `timeout_seconds` (default 120) stops the code; variables stay. A call still running at the reply deadline answers `running` with a `job_id`; `job` waits for the result or cancels the work. If `execute` cannot get a worker for the program by the reply deadline, it returns `busy` without running the code. Time spent waiting for a worker does not count toward `timeout_seconds`. Encoding and sending large results may delay delivery of the reply.

`stray_threads` can list threads that started during the call and were still running when it finished. When calls overlap, the list includes only threads linked to this program through a variable or the thread’s target function.

### Shared programs and interrupted edits

For overlapping `open_program` requests, the last successful request in acceptance order selects that client’s default. Closing the default selects the most recent successful request among the remaining programs in the same order. Failed and cancelled opens leave the default unchanged. Finishing analysis of another `--open` program also preserves a default already in use.

An `execute` waiting for startup can only use a program opened by `--open`. When several requests from one client omit the target, they keep the startup program selected by the first request. For startup programs the client has yet to use, the order of the `--open` arguments determines priority regardless of when analysis finishes. For repeated paths and aliases of the same program, the last successful request determines its position. If `list_programs` shows a `current` program while startup is still in progress, the same client keeps that choice when other programs finish opening. Listing alone acquires no lease on a program.

A failed listing or a reply with `current: null` leaves the default unchanged. During startup the server remembers up to 128 choices for clients that have only requested a listing. At capacity, new clients see `current: null`. Specify the full project path for edits or list the programs again after startup.

If the program is busy and cannot run the requested analysis with `analyze=true`, retry once the current call finishes.

An `execute` accepted before startup finishes waits for the `--open` candidates before resolving a short name. If `execute` or `close_program` returns `STARTUP_PENDING`, supply the full project path or try again after registration finishes. Multiple matches produce `AMBIGUOUS_PROGRAM`. Choose a full path from `error.details.candidates`.

If the source changes between lookup and loading, a new import returns `PROGRAM_CHANGED` before saving to the project. Wait for updates to the source file to finish and check the project files before retrying. Save As invalidates the original binding in headless mode too. Call `open_program` with the intended project path.

Another client can open the same program to see the same Ghidra edits. Each client keeps its own variables and previous result. Closing releases the caller’s binding. A headless close saves the changes first (not with `save=false`, nor on a server started with `--no-autosave`), also while another client has the same program open. If a call of that other client is running, the close does not wait for it: the result’s `note` says the changes are still unsaved, and an explicit `save=true` answers `BUSY` instead. With `save=false`, unsaved changes can remain after the last client releases the program if another Ghidra consumer holds it open. Check `note` and `unsaved`.

Over HTTP the server identifies clients by the `mecha_lease` cookie. If your client does not keep cookies, pass the first `lease_id` you receive with every later call. When you supply neither a cookie nor an ID, `open_program`, `execute` and any `list_programs` reply showing a current program return a `lease_id` and a `lease_note`. Omitting the ID starts a new client that may have a different startup default. Preserve the ID to resume the same HTTP analysis after a reconnect. Treat lease and operation IDs as private.

An HTTP server cannot see a client leave. A lease and its variables stay until `close_program`, so close the programs when done. The GUI’s stdio relay is the exception: it gives its lease back when its client ends.

If headless autosave fails after analysis or on disconnect, reopen the program by its project path with `analyze=false` while the server is running. When analysis committed before the save failed, `analysis="completed"`, `modified` and `unsaved` describe the outcome. Review the edits and call `db.save()` to keep them. To discard them, check that no other client holds the program and call `close_program(save=false)`.

For an edit that must be recoverable, generate a UUID before sending `execute` and pass it as `operation_id`. The same option is available on `open_program` and `close_program`. After a lost reply, call `job(job_id=operation_id)`. Repeating the same request with the same ID reuses the original outcome. Reusing the ID with different arguments returns `OPERATION_ID_CONFLICT`. Keep an explicit `lease_id` unchanged on retries. If you omitted it the first time, omit it again.

Specify both `program` and `operation_id` on `close_program` and reuse them on retries. Omitting the target selects the default program when the request is accepted. Without an operation ID a retry is a new request and may close another program. Cancelling a queued close before saving or discarding begins preserves the lease and its edits. If saving already started, check the final outcome.

The `wait_seconds` budget for `job` includes time spent waiting for the journal. If you cancel during initial registration and receive `status="running"` with `phase="registering"`, check the job again with the same operation ID. A retry with that ID keeps the cancellation. While the journal is unavailable, the server keeps the cancellation in memory. If the server exits before it can write the cancellation, check the program state before retrying after restart.

After a lost first response without a cookie, a retry with the same operation ID or a `job` query recovers the original `lease_id` while the job is in memory. Durable receipts omit leases. Earlier versions excluded `lease_id` from retry matching. After an upgrade, look up those operations with `job(job_id=operation_id)` because resending them with an explicit lease can return `OPERATION_ID_CONFLICT`.

A job in `running` with `still_running=true` retains its ID until the worker exits. The final timeout or cancellation includes the observed changes. After a restart, the project’s hidden `.<project>.mecha-operations.sqlite3` file provides a receipt with the target, final status when available, and observed edit and save counts. While the server runs, working files with `-wal` and `-shm` appended sit next to it. Receipts are kept for 30 days; older ones are dropped at the next start. If execution ended before the final acknowledgement, the receipt reports `OPERATION_OUTCOME_UNKNOWN`. Inspect the program before issuing a new edit. Use `job(job_id=operation_id, action="history")` for ordered confirmations of tracked edits and saves, including their short descriptions. Pass `next_offset` back as `offset` for the next 50 events. After a server restart, open the program again with a fresh operation ID before continuing work. The receipt stores metadata only. Direct Ghidra calls can make changes outside the tracked `db` operations.

When a call edits other programs through `programs`, `peer_unsaved` reports their unsaved state by program. The `unsaved` flag covers both the current program and the programs edited. If the server cannot log an event, check `journal_error` and `effects`. Inspect the program before retrying to avoid repeating an edit or save that already succeeded.

### Raw images and API lookup

For raw files, supply the language and `loader="BinaryLoader"`. Optional `image_base` and `entry_point` take absolute addresses as integers or `0x` strings. Both are applied before analysis. The entry point must be in the loaded image. A default raw image mapped at zero can also be opened with `image_base=0`. Different layouts of the same input produce separate project programs.

Moving the image or removing its entry point after import can cause `IMPORT_OPTIONS_MISMATCH` when you try to reuse it with the original options. To inspect the current mapping, open the full project path without `image_base` or `entry_point`. If the configured entry point is still an external entry point, `entry_point` shows its current address.

A GZF archive preserves the language and compiler of its program. If you supply a different `language` or `compiler`, the server returns `IMPORT_OPTIONS_MISMATCH` before saving a new copy. For an archived raw image, `image_base` alone moves the recorded entry point with the image. `entry_point` alone keeps the archived base. Repeat the same options to reuse that copy.

Restoring a GZF preserves any gap between the image base and the first memory block. If the server cannot verify the layout options of an older copy, it creates a new copy from the archive. To continue working with previous edits, open the existing copy by its full project path.

`db.types.get` and `db.types.apply` distinguish `Demo` from `Demo.conflict`. For a missing type, `get` returns `None` and `apply` returns `TYPE_NOT_FOUND` without changing existing data. If several categories contain the same name, choose a full path from `error.details.candidates` in the `AMBIGUOUS_TYPE` response.

For a Java method, use the search hit’s fully qualified `id` to retrieve that exact declaration. A query such as `Program.startTransaction` also looks up inherited methods and reports `declared_by`. String queries match the full defined value. Type details include `member_count` and all members locally. If the response exceeds the output budget, slice the result kept in `_`, for example `_.members[400:450]` after returning a type model.

## Writing

- Every `db` write method (`db.rename`, `db.set_comment`, `function.rename`, `function.set_signature`, `db.types.apply`, …) is one short transaction and one undo step named `Mecha: …`.
- `db.write("description", fn)` runs `fn()` for a single program and rolls back its transaction if an exception escapes. Nested `db.write` calls join the outer transaction. Catching an inner exception in the outer callback does not roll back just the inner edits.
- Complete all edits synchronously in the callback. Returning an iterator, a coroutine, a container with custom traversal methods or an object with a custom `to_wire()` method raises `BAD_ARGUMENT`, including inside a list or dictionary. Call custom converters and collect values into a plain `list` or `dict` inside the callback. You can return built-in `db` models directly. Put edits in the body of the callback. A generator closed outside the managed result cleanup cannot start a new edit from its `finally` block. Perform decompilation and edits to other programs outside the callback. An uncommitted transaction, including one aborted by a nested transaction, raises `TRANSACTION_NOT_COMMITTED`.
- A raw Ghidra write outside `db.write` fails with `NoTransactionException`; the hint says what to do.
- `db.undo()` undoes steps made through `db`. If you cancel a multi-step undo, it stops between steps. The result reports the completed steps in `changes` even if a later step fails.
- An unmatched `program.startTransaction` produces an `open_transaction` warning. In headless mode it blocks further `db` writes and analysis on reopen until the owner ends the transaction or calls `db.rollback_open_transaction()`. Recovery reports `OPEN_TRANSACTION` for a transaction shared across domain objects or when rollback cannot be verified. In the GUI use `program.endTransaction(id, False)` only for transactions you started.
- Changes reach the project on `db.save()`, when a program is closed, and when the server stops (headless backend). If saving during `close_program` fails, the session stays open so you can recover your edits, retry, or explicitly discard them with `save=false`.

## Recipes and resources

`search` serves about thirty recipes: tested snippets for common tasks (overview, callers of imports, strings to functions, call arguments, crypto constants, batch rename, …). Ask for a task, or for `recipe:<name>` to get the code. The same texts are MCP resources: `ghidra://docs/api`, `ghidra://docs/recipes`, `ghidra://docs/recipes/{name}`.
