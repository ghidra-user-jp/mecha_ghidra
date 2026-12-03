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

A call that runs longer than the reply deadline (45 s by default) answers `status: "running"` with a `job_id` instead of running into the client's tool timeout; see [Long calls](#long-calls).

<a id="first-analysis"></a>

## First analysis

1. `open_program` with a file path imports the file, runs Ghidra's auto-analysis, saves, and returns the program's facts. A matching SHA-256 reuses an existing import when it also matches the requested language, compiler and loader. To import a different variant, pass the original file path and the desired options.

   ```json
   {"path": "/samples/sample.exe"}
   ```

   ```json
   {"status": "ok", "program": "/sample.exe", "format": "Portable Executable (PE)", "language": "x86:LE:32:default",
    "function_count": 296, "analyzed": true, "entry_points": ["entry@0x401e46"], "analysis": "completed", "imported": true}
   ```

2. `execute` runs Python against it. The `db` API is listed in the tool's description.

   ```python
   {name: sorted({x.function for x in db.xrefs_to(name) if x.function})
    for name in ["CreateFileW", "WriteFile", "connect"] if name in [s.name for s in db.imports()]}
   ```

3. `search` answers "how do I…" with the matching `db` method, a recipe, or the Ghidra class.

## How `execute` behaves

**Names.** `db` (the API), `program` / `currentProgram` (Ghidra's `Program`), `flat` (`FlatProgramAPI`), `monitor` (the call's `TaskMonitor`), `programs` (the `db` of every open program), `search(query)`, and `_` (the previous result). `from ghidra… import …` works. Variables, imports and functions persist per client lease and program.

Accessing another program through `programs[name]` reserves it until this snippet finishes. If another call already holds that program, the access raises `BUSY`. Retry once that call finishes. Apply db edits on the execute thread or inside its `db.write` callback. A worker thread can compute values and return them to that thread for editing. A project path with a folder selects that exact program.

**Result.** The value of the last expression, or of a variable named `result`. `print` output comes back as `stdout`. Any value serializes: models as objects with hex addresses, Ghidra objects as short summaries, anything unknown as a tagged string.

**Size.** A result larger than the budget (24,000 characters, `max_output_chars`) is cut along its structure: a list keeps its first items and says how many there are; a `{name: code}` map keeps whole functions and names the rest. The full value stays in `_`, so the next call can slice or filter it.

**Errors.** A failure is a result with `status: "error"`: the traceback of your code only, the Java exception if there was one, and hints. Variables assigned before the failure are kept.

<a id="long-calls"></a>

**Long calls.** `timeout_seconds` (default 120) stops the code; variables stay. A call still running at the reply deadline answers `running` with a `job_id`; `job` waits for the result or cancels the work. While a program is busy, another call for it waits up to the deadline and then answers `busy`. Other programs are unaffected.

### Shared programs and interrupted edits

Opening a program makes it the default for that client. Another client can open the same program to see the same Ghidra edits. Each client keeps its own variables and previous result. Closing releases the caller’s binding. A headless close saves the changes first (not with `save=false`, nor on a server started with `--no-autosave`), also while another client has the same program open. If a call of that other client is running, the close does not wait for it: the result’s `note` says the changes are still unsaved, and an explicit `save=true` answers `BUSY` instead. Disposal takes place on the last close.

Over HTTP the server tells clients apart by the `mecha_lease` cookie. A client that keeps no cookies, as Claude Code and Codex do not, passes the `lease_id` returned by `open_program` with every later call. The result of an `open_program` or `execute` call that came without one carries the `lease_id` to pass and a `lease_note` saying so. A call that leaves it out sees no open program: the hint of `PROGRAM_NOT_OPEN` and the `lease_note` of `list_programs` point back to `lease_id`. Preserve the ID to resume the same HTTP analysis after a reconnect. Treat lease and operation IDs as private.

An HTTP server cannot see a client leave. A lease and its variables stay until `close_program`, so close the programs when done. The GUI’s stdio relay is the exception: it gives its lease back when its client ends.

For an edit that must be recoverable, generate a UUID before sending `execute` and pass it as `operation_id`. The same option is available on `open_program` and `close_program`. After a lost reply, call `job(job_id=operation_id)`. Repeating the same request with the same ID reuses the original outcome. Reusing the ID with different arguments returns `OPERATION_ID_CONFLICT`.

A job in `running` with `still_running=true` retains its ID until the worker exits. The final timeout or cancellation includes the observed changes. After a restart, the project’s hidden `.<project>.mecha-operations.sqlite3` file provides a receipt with the target, final status when available, and observed edit and save counts. While the server runs, working files with `-wal` and `-shm` appended sit next to it. Receipts are kept for 30 days; older ones are dropped at the next start. If execution ended before the final acknowledgement, the receipt reports `OPERATION_OUTCOME_UNKNOWN`. Inspect the program before issuing a new edit. Use `job(job_id=operation_id, action="history")` for ordered confirmations of tracked edits and saves, including their short descriptions. Pass `next_offset` back as `offset` for the next 50 events. After a server restart, open the program again with a fresh operation ID before continuing work. The receipt stores metadata only. Direct Ghidra calls can make changes outside the tracked `db` operations.

### Raw images and API lookup

For raw files, supply the language and `loader="BinaryLoader"`. Optional `image_base` and `entry_point` take absolute addresses as integers or `0x` strings. Both are applied before analysis. The entry point must be in the loaded image. Different layouts of the same input produce separate project programs.

For a Java method, use the search hit’s fully qualified `id` to retrieve that exact declaration. A query such as `Program.startTransaction` also looks up inherited methods and reports `declared_by`. String queries match the full defined value. Type details include `member_count` and all members locally. If the response exceeds the output budget, slice the result kept in `_`, for example `_.members[400:450]` after returning a type model.

## Writing

- Every `db` write method (`db.rename`, `db.set_comment`, `function.rename`, `function.set_signature`, `db.types.apply`, …) is one short transaction and one undo step named `Mecha: …`.
- `db.write("description", fn)` runs `fn()` in one transaction and rolls everything back if it raises. Use it to group edits and for writes through the raw Ghidra API. Do not decompile inside it.
- A raw Ghidra write outside `db.write` fails with `NoTransactionException`; the hint says what to do.
- `db.undo()` undoes steps made through `db`. The result of each call lists the `changes` it committed.
- If code leaves a transaction open (`program.startTransaction` without the matching end), the result reports `open_transaction` and `db` writes are refused until it is ended or discarded with `db.rollback_open_transaction()`.
- Changes reach the project on `db.save()`, when a program is closed, and when the server stops (headless backend). If saving during `close_program` fails, the session stays open so you can recover your edits, retry, or explicitly discard them with `save=false`.

## Recipes and resources

`search` serves about thirty recipes: tested snippets for common tasks (overview, callers of imports, strings to functions, call arguments, crypto constants, batch rename, …). Ask for a task, or for `recipe:<name>` to get the code. The same texts are MCP resources: `ghidra://docs/api`, `ghidra://docs/recipes`, `ghidra://docs/recipes/{name}`.
