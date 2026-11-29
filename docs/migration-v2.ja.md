[English](migration-v2.md) | [日本語](migration-v2.ja.md) · [README](../README.ja.md)

# v1からの移行

v2はCode Mode方式で作り直した版です。v1のツール構成とオプションは引き継いでいません。ツール名、引数、結果の形、コマンドラインオプションがすべて変わりました。v1で作ったプロジェクトは通常のGhidraプロジェクトなので、そのまま開けます。

## 変更の要点

v1は操作ごとにツールを提供していました（既定で58個、fullプロファイルで82個）。v2は6個で、解析と編集は `execute` が `db` に対して実行するPythonで行います。セッションに名前を付ける「ターゲット」はなくなりました。プログラムはプロジェクト内のパス（`/sample.exe`）で指定し、そのうち1つがカレントのプログラムです。取り込みは既定で解析まで行います。v1の `run_script` は既定で無効でしたが、v2ではコードの実行が常に有効です。v2のサーバーを公開する前に[セキュリティ](configuration.ja.md#security)を読んでください。

## ツール

| v1 | v2 |
| --- | --- |
| `list_targets`、`get_program_info`、`list_project_programs` | `list_programs`、`db.info` |
| `create_project`、`import_program`、`load_project_program`、`open_program`、`analyze_program` | `open_program`（取り込み、解析、オープンを行う） |
| `close_session`、`close_session_and_remove_program` | `close_program` |
| `save_project_program` | `db.save()`（閉じるときと終了時にも保存する） |
| `get_operation`、`cancel_operation` | `job` |
| `list_functions`、`get_function`、`list_namespaces` | `db.functions`、`db.function(ref)`、`Function.namespace` |
| `decompile_function` | `db.decompile(1個または複数)`、`Function.decompile()` |
| `disassemble` | `db.disassemble(ref, count)` |
| `get_xrefs`、`get_call_edges` | `db.xrefs_to`、`db.xrefs_from`、`Function.callers`、`Function.callees`、`db.callgraph` |
| `list_strings`、`list_imports`、`list_exports`、`list_segments`、`list_data_items`、`get_data_by_label`、`search_symbols` | `db.strings`、`db.imports`、`db.exports`、`db.segments`、`db.data_at`、`db.symbols` |
| `get_bytes`、`search_bytes`、`set_bytes` | `db.bytes`、`db.read_int`、`db.search_bytes`、`db.search_text`、`db.patch_bytes` |
| `apply_edits`、`create_label`、`get_comments` | `db.rename`、`db.set_comment`、`Function.rename`、`Function.set_comment`、`db.comments`。まとめるときは `db.write` |
| `set_function_prototype`、`set_local_variable_type`、`rename_variable` | `Function.set_signature`、`Function.set_variable_type`、`Function.rename_variable` |
| `list_data_types`、`get_data_type`、`create_struct`、`add_struct_members`、`create_enum`、`parse_c_declarations`、`set_global_data_type` | `db.types.find`、`db.types.get`、`db.types.parse_c`、`db.types.apply` |
| `undo_program_change`、`redo_program_change` | `db.undo()`。redoは `program.redo()` |
| `batch_read` | 不要。`execute` 1回で複数の読み取りを行う |
| `read_result`、`search_result` | 不要。結果の全体は `_` に残る |
| `run_script`、`list_scripts`、`get_script_info` | `execute` |
| ブックマーク、`export_program`、`create_function`、`delete_function` | `execute` からGhidraのAPIを使う（`db.functions.create`。ほかは `search` で探せる） |
| BSimのツール | `db.bsim` とレシピ（[BSim](bsim.ja.md)） |
| 共有プロジェクトのツール | `db.shared`（[共有プロジェクト](shared-projects.ja.md)） |
| `get_gui_context`、`show_in_gui` | `db.gui.context()`、`db.gui.show(ref)`（[GUI](gui-live.ja.md)） |

各ツールの `target` 引数は、`execute` と `close_program` の `program` 引数になりました。省略できます。

## オプション

| v1 | v2 |
| --- | --- |
| `--target-name`、`--domain-path`、`--session` | `--open PATH`（複数指定可） |
| `--allowed-import-root` | `--import-root` |
| `--allowed-project-root`、`--allowed-export-root` | 廃止 |
| `--tool-profile`、`--allow-category`、`--add-category`、`--allow-safety`、`--allow-operation-level`、`--enable-tool`、`--disable-tool`、`--tool-description-mode` | 廃止。書き込みを拒否するには `--read-only` |
| `--mcp-host`、`--mcp-port`、`--mcp-path` | `--host`、`--port`、`--path`（旧名も使える） |
| `--large-result-*`、`--result-cache-*` | `--max-output-chars` |
| `--lock-timeout-seconds`、`--script-queue-timeout-seconds` | `--reply-deadline-seconds`、`--default-timeout`、`--max-timeout` |
| `--script-root` | 廃止 |
| `--ghidra-server-password`、`--bsim-password` | 廃止。`--…-password-env` だけ |
| `--shared-sync-exclusive-checkout` | `db.shared.checkout(exclusive=True)` |
| `--bsim-remote-cache-dir` | 廃止。一致した結果にプログラムの `url` が載るので、GhidraのAPIで開く |

## 動作

- **結果。** 各ツールは `status`（`ok`、`error`、`timeout`、`cancelled`、`running`、`busy`）とデータを返します。`request_id` による再送の仕組みはありません。書き込みは名前付きのundo 1段になり、確定した内容は結果の `changes` に載ります。
- **解析。** `open_program` は、`analyze` がfalseでなければ解析します。
- **保存。** `--no-autosave` を指定しない限り、プログラムは閉じるときと終了時に保存されます。
- **HTTP。** 引き続きステートレスです。進捗を送れるよう、応答がストリームになる場合があります。
- **パッケージ。** importするパッケージは `mecha_ghidra` です（v1は `ghidra_mcp` と `ghidra_headless`）。コマンド名は変わりません。

v1のツール名を前提に書いたスキルやプロンプトは書き直しが必要です。`execute` のツール説明と `search` を参照してください。
