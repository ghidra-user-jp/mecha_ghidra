[English](migration-v2.md) | [日本語](migration-v2.ja.md) · [README](../README.md)

# Migrating from v1

v2 is a rewrite in the Code Mode style. Nothing of v1's tool surface or option set is kept: tool names, arguments, result shapes and command-line options all changed. Projects created by v1 are ordinary Ghidra projects and open unchanged.

## What changed in one paragraph

v1 offered one tool per operation (58 by default, 82 in the full profile). v2 offers six; analysis and edits are Python run by `execute` against `db`. A session is no longer a named *target*: programs are addressed by their project path (`/sample.exe`), and one is the current program. Importing analyses by default. Code execution is always on, where v1's `run_script` was off by default — read [Security](configuration.md#security) before exposing a v2 server.

## Tools

| v1 | v2 |
| --- | --- |
| `list_targets`, `get_program_info`, `list_project_programs` | `list_programs`; `db.info` |
| `create_project`, `import_program`, `load_project_program`, `open_program`, `analyze_program` | `open_program` (imports, analyses, opens) |
| `close_session`, `close_session_and_remove_program` | `close_program` |
| `save_project_program` | `db.save()` (also on close and at exit) |
| `get_operation`, `cancel_operation` | `job` |
| `list_functions`, `get_function`, `list_namespaces` | `db.functions`, `db.function(ref)`, `Function.namespace` |
| `decompile_function` | `db.decompile(one or many)`, `Function.decompile()` |
| `disassemble` | `db.disassemble(ref, count)` |
| `get_xrefs`, `get_call_edges` | `db.xrefs_to`, `db.xrefs_from`, `Function.callers`, `Function.callees`, `db.callgraph` |
| `list_strings`, `list_imports`, `list_exports`, `list_segments`, `list_data_items`, `get_data_by_label`, `search_symbols` | `db.strings`, `db.imports`, `db.exports`, `db.segments`, `db.data_at`, `db.symbols` |
| `get_bytes`, `search_bytes`, `set_bytes` | `db.bytes`, `db.read_int`, `db.search_bytes`, `db.search_text`, `db.patch_bytes` |
| `apply_edits`, `create_label`, `get_comments` | `db.rename`, `db.set_comment`, `Function.rename`, `Function.set_comment`, `db.comments`; group with `db.write` |
| `set_function_prototype`, `set_local_variable_type`, `rename_variable` | `Function.set_signature`, `Function.set_variable_type`, `Function.rename_variable` |
| `list_data_types`, `get_data_type`, `create_struct`, `add_struct_members`, `create_enum`, `parse_c_declarations`, `set_global_data_type` | `db.types.find`, `db.types.get`, `db.types.parse_c`, `db.types.apply` |
| `undo_program_change`, `redo_program_change` | `db.undo()`; redo through `program.redo()` |
| `batch_read` | not needed: one `execute` call does several reads |
| `read_result`, `search_result` | not needed: the full result stays in `_` |
| `run_script`, `list_scripts`, `get_script_info` | `execute` |
| bookmarks, `export_program`, `create_function`, `delete_function` | the Ghidra API in `execute` (`db.functions.create`; `search` finds the rest) |
| BSim tools | `db.bsim` and recipes ([BSim](bsim.md)) |
| shared-project tools | `db.shared` ([Shared projects](shared-projects.md)) |
| `get_gui_context`, `show_in_gui` | `db.gui.context()`, `db.gui.show(ref)` ([GUI](gui-live.md)) |

Every tool's `target` argument became `program` on `execute` and `close_program`, and it is optional.

## Options

| v1 | v2 |
| --- | --- |
| `--target-name`, `--domain-path`, `--session` | `--open PATH` (repeatable) |
| `--allowed-import-root` | `--import-root` |
| `--allowed-project-root`, `--allowed-export-root` | removed |
| `--tool-profile`, `--allow-category`, `--add-category`, `--allow-safety`, `--allow-operation-level`, `--enable-tool`, `--disable-tool`, `--tool-description-mode` | removed; `--read-only` refuses writes |
| `--mcp-host`, `--mcp-port`, `--mcp-path` | `--host`, `--port`, `--path` (the old names still work) |
| `--large-result-*`, `--result-cache-*` | `--max-output-chars` |
| `--lock-timeout-seconds`, `--script-queue-timeout-seconds` | `--reply-deadline-seconds`, `--default-timeout`, `--max-timeout` |
| `--script-root` | removed |
| `--ghidra-server-password`, `--bsim-password` | removed; only `--…-password-env` |
| `--shared-sync-exclusive-checkout` | `db.shared.checkout(exclusive=True)` |
| `--bsim-remote-cache-dir` | removed; a match carries the `url` of its program, to open through the Ghidra API |

## Behaviour

- **Results.** Each tool returns `status` (`ok`, `error`, `timeout`, `cancelled`, `running`, `busy`) plus its data. There is no `request_id` replay; a write is one named undo step and `changes` in the result says what was committed.
- **Analysis.** `open_program` analyses unless `analyze` is false.
- **Saving.** Programs are saved on close and at exit unless `--no-autosave` is given.
- **HTTP.** Still stateless; responses may now be streams so progress can be sent.
- **Package.** The import package is `mecha_ghidra` (v1: `ghidra_mcp` and `ghidra_headless`); the command name is unchanged.

Skills and prompts written for v1's tool names need rewriting; the tool description of `execute` and `search` are the reference.
