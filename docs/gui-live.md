[English](gui-live.md) | [日本語](gui-live.ja.md) · [README](../README.md)

# GUI live sharing

With `--backend gui` the server runs inside a real Ghidra GUI. The AI works on the programs open in that Ghidra, and the person at the screen sees every rename, comment and type change the moment it is made, can undo it, and can keep editing at the same time.

## Starting

The project must already exist; the GUI backend never creates one.

```bash
uv run mecha_ghidra --backend gui --project-location /path/to/analysis.gpr --transport http --port 8081
```

That command becomes the Ghidra GUI and serves MCP on the port. Connect a client to `http://127.0.0.1:8081/mcp`.

A stdio client can start it instead. Add `--backend gui` to the stdio command in the client's configuration:

```toml
[mcp_servers.mecha_ghidra]
command = "uv"
args = ["--directory", "/absolute/path/to/mecha_ghidra", "run", "mecha_ghidra",
        "--backend", "gui", "--project-location", "/absolute/path/to/analysis.gpr", "--transport", "stdio"]
env = { GHIDRA_INSTALL_DIR = "/absolute/path/to/ghidra_12.2_PUBLIC", JAVA_HOME = "/absolute/path/to/jdk-25" }
```

On Linux also pass `DISPLAY` (and `XAUTHORITY`) in `env`.

<a id="registry"></a>

### How the stdio case works

The process the client starts is a small relay. It looks for a Ghidra GUI already running for that project and, if there is none, starts one detached from the client. Then it forwards MCP messages to it. Consequences:

- **The GUI outlives the client.** It holds the user's unsaved work, so only the user ends it, by exiting Ghidra. When a client disconnects, no tab closes and nothing is saved. A relay that ends only gives back that client's variables and its bindings to the programs it opened.
- **Several clients share one GUI.** A second relay for the same project attaches to the running one.
- **Nothing restarts by itself.** After Ghidra exits, a relay answers `RUNTIME_UNAVAILABLE`; start a new session to open the GUI again.

The relay finds the running GUI through a record in a per-user directory (`~/Library/Application Support/mecha_ghidra/gui-runtimes` on macOS, `$XDG_STATE_HOME/mecha_ghidra/gui-runtimes` on Linux, `%LOCALAPPDATA%\mecha_ghidra\gui-runtimes` on Windows). Liveness is an operating-system file lock the GUI process holds, not a process id. The record (readable by the user only) holds the loopback endpoint and a random bearer token; the detached GUI accepts no request without it.

`--transport http` is refused when a GUI for the project is already running: connect to the running one.

## What differs from headless

| | Headless | GUI |
| --- | --- | --- |
| Programs | Imported and owned by the server | Owned by Ghidra; `open_program` opens a project program as a visible tab |
| Import and analysis | `open_program` does both | Done by the user in Ghidra; `open_program` with a file outside the project, `analyze`, `language`, `loader` and `db.analyze()` answer `GUI_UNSUPPORTED` |
| `close_program` | Saves and closes | Stops using the program here; the tab stays, nothing is saved |
| Saving | On `db.save()`, on close, at exit | Only on `db.save()`, which is Ghidra's own save: it also saves the user's unsaved changes and clears the undo history. Do it when the user asks |
| Version control, BSim | `db.shared`, `db.bsim` | Left to the user; not offered |
| Extra API | — | `db.gui` |

`db.gui.context()` tells what the user is looking at: the active tool, its program, the cursor address and function, the selection, the titles of open dialogs, and whether that program is the one this call works on. `db.gui.show(ref)` moves the user's listing to a function or address. The AI's program does not follow the user's tab or cursor on its own.

When a local file matches multiple project programs by SHA-256, `open_program` returns `AMBIGUOUS_IMPORT` and up to ten candidate paths. Open the intended copy by its exact project path.

Closing the last tab showing a program or using Save As to switch files invalidates the old path. Calls for it return `PROGRAM_NOT_OPEN`. Queued saves, edits, undo operations and navigation recheck the project, tab and original file just before starting. Choosing Don’t Save prevents a queued save from writing the discarded changes even if you reopen the file immediately. Returning to the same path with a second Save As leaves the old session invalid. Call `open_program` with the intended path to continue.

After you close the project, `list_programs` and `open_program` return `PROJECT_CLOSED`. An `execute` call targeting a previously open program returns `PROGRAM_NOT_OPEN`.

## Writes next to a person

Ghidra shares transactions across threads. An edit made while a transaction is open joins that transaction. Rolling it back also discards the edit. The GUI backend takes the following precautions.

- A `db` write, and the whole of a `db.write(description, fn)`, waits until no transaction is open on the program (up to 30 s, then `PROGRAM_BUSY`) and runs on Ghidra's Swing thread as one transaction named `Mecha: …`.
- It waits the same way while Ghidra saves the program and while a save prompt is up (closing a changed tab, Save As, exit). If the prompt stays unanswered, the call answers `PROGRAM_BUSY` with the titles of the dialogs Ghidra shows. Ghidra holds a lock on the program during that time, and a write started under it would freeze Ghidra. `db.save()` and `db.undo()` are treated the same.
- Because it runs on the Swing thread, **the GUI is frozen while `fn` runs**. Keep it to the edits themselves; decompile and compute before. `db.decompile` inside a write is refused, and so are `db.save` and `db.gui.show`.
- `db.undo()` undoes only steps named `Mecha: …`. If the user's edit is on top of the undo history, it answers `UNDO_REFUSED` instead of undoing the user's work.
- The server holds Ghidra's transaction manager lock while checking for an idle program and starting a transaction, and while checking and undoing each step. Before saving, the server locks the idle program to prevent new edits until the save finishes. If Ghidra does not expose the required API or several domain objects share the transaction manager, writes, saves and Undo return `GUI_UNSUPPORTED`. Use Ghidra directly for these operations.
- If another thread joined the transaction and aborted it, the call answers `TRANSACTION_NOT_COMMITTED` rather than reporting success.
- The call's timeout also stops code inside a write section, and the section is rolled back.
- A raw `program.startTransaction()` that is never ended makes later writes wait, and the user's edits join it. A transaction that appears during a call and is still open at its end is reported in the result's `open_transaction`. It may be the user's command or auto-analysis, so the server never ends it for you: end your own with `program.endTransaction(id, True)`. `db.write` cannot leak one.

Ghidra background work such as auto-analysis can still join a transaction after it starts. A rollback then affects those changes too. A write blocked in a Java call that ignores cancellation freezes the GUI until it returns. `modified` in a result is also true when only the user edited during the call.

## Dialogs and prompts

The server never answers Ghidra's prompts for the user: not the "analyze now?" question of an unanalysed program, not the user agreement, not a save prompt. An open modal dialog is named in `list_programs`, in `db.gui.context()` and in start-up messages, so the AI can tell the user what is waiting. Code run through `execute` can itself open dialogs (`Msg.showError`, script-style `ask…` calls); avoid those in a GUI session.

## Exit

Exiting Ghidra ends the server. SIGTERM and SIGINT ask Ghidra to close, which shows its own "save changes?" prompt when something is unsaved; cancelling it keeps everything running.

## Verified

With a real Ghidra 12.2 GUI on macOS: start-up stages, opening and re-binding tabs, writes visible at once with one undo step each, a user's edit surviving `db.undo`, rollback of `db.write`, the refusals above, `db.gui`, relays attaching, sharing and reporting a GUI that exited, the save prompt on a signal, and a project closed by the user. Not verified on this code: Windows and Linux (the detach rules for Windows and the display checks for Linux are carried over from v1, where they ran in CI), a first-run user-agreement dialog, and versioned files.
