[English](configuration.md) | [日本語](configuration.ja.md) · [README](../README.ja.md)

# 設定

設定はすべてコマンドラインオプションで行います。一覧は `mecha_ghidra --help` で表示できます。読み取る環境変数は、`GHIDRA_INSTALL_DIR`、Ghidra自身が使うJDKの変数（`JAVA_HOME`）、秘密情報のために指定した変数だけです。

## オプション

| オプション | 既定値 | 意味 |
| --- | --- | --- |
| `--ghidra-path` | `$GHIDRA_INSTALL_DIR` | Ghidraのインストール先 |
| `--backend headless\|gui` | `headless` | 自前のプロジェクトを使うか、[GhidraのGUIの中で動かす](gui-live.ja.md)か |
| `--project-location` | `~/.mecha_ghidra/projects` | プロジェクトのディレクトリ、または `.gpr` ファイルのパス |
| `--project-name` | `mecha` | プロジェクト名（`.gpr` のパスを指定したときは無視） |
| `--open PATH` | なし | 起動時に開くファイルまたはプロジェクト内のプログラム（複数指定可） |
| `--import-root DIR` | 制限なし | `open_program` が取り込めるのはこのディレクトリの下だけになる（複数指定可） |
| `--read-only` | 無効 | `db` の書き込み、`db.write`、`db.save` を拒否する |
| `--no-autosave` | 無効 | 閉じるときと終了時にプログラムを保存しない |
| `--transport stdio\|http` | `stdio` | MCPの接続方式 |
| `--host`、`--port`、`--path` | `127.0.0.1`、`8081`、`/mcp` | HTTPの待ち受け |
| `--auth-token-env VAR` | なし | `Authorization: Bearer <VARの値>` を必須にする |
| `--default-timeout` | 120 | `execute` のタイムアウト（秒） |
| `--max-timeout` | 3600 | `timeout_seconds` の上限 |
| `--reply-deadline-seconds` | 45 | 実行中なら `running`、実行枠が空かなければ `busy` を返す（0なら実行枠を待ち続ける） |
| `--max-output-chars` | 24000 | 結果の大きさの既定の予算 |
| `--ghidra-server-user`、`--ghidra-server-password-env` | なし | [共有プロジェクト](shared-projects.ja.md)のログイン |
| `--bsim-url`、`--bsim-password-env` | なし | [BSim](bsim.ja.md)のデータベース |
| `--log-level` | `INFO` | 標準エラーへのログ |

コマンドは3つです。`mecha_ghidra`（サーバーを起動）、`mecha_ghidra api`（モデルに見せるAPIの要約を表示）、`mecha_ghidra doctor`（インストールを確認）。

<a id="transports"></a>

## 接続方式

**stdio。** クライアントがサーバーを起動・終了します。起動処理はハンドシェイクを待たせません。`tools/list` はすぐに返り、Ghidraを必要とする呼び出しは応答期限まで待ってから `STARTUP_PENDING` を返します。

**Streamable HTTP。** MCP の通信はステートレスです。サーバーは HTTP Cookie またはツール引数の `lease_id` で、各クライアントの使用権を識別します。Cookie を保持しないクライアント（Claude Code、Codex など）では、モデルが `lease_id` を毎回渡します。実行結果はメモリに、操作の受付・変更・完了の記録はプロジェクトの SQLite に30日間保持します。短い呼び出しにはJSONで応答し、進捗を通知する呼び出しにはストリームで応答します。HTTPでは、クライアントの `notifications/cancelled` はサーバーに届きません（SDKが破棄します）。長い処理の取り消しには `job` ツールを使ってください。接続が切れた場合、その接続が運んでいた呼び出しは取り消されます。

`--host` に特定のアドレスを指定しない限り、ループバックの `Host` と `Origin` だけを受け付けます。コンテナ内で `0.0.0.0` で待ち受ける場合も同じです。これは、WebページがDNSリバインディングでサーバーに到達するのを防ぐためです。

## 上限と長い呼び出し

`execute` の `timeout_seconds` はコードの実行時間を制限します。`--reply-deadline-seconds` は要求の受付から数えます。期限までに実行枠を確保できない場合は、コードを実行せずに `busy` を返します。0を指定すると実行枠の待ち時間に上限を設けません。期限の時点で実行中なら `status: "running"` と `job_id` を返し、処理は自身のタイムアウトまで続きます。大きな結果の変換や送信で応答の到着が遅れることがあります。

停止は段階的に行います。まずGhidraのタスクモニタを取り消し、次にコードの次の行で例外を発生させ、最後にJavaのスレッドに割り込みます。それでも止まらないコード（3つとも無視するネイティブ呼び出し）は `still_running` として報告し、そのプログラムは処理が戻るまで `busy` を返します。

## プログラムと保存

ヘッドレスでは、`open_program` はプロジェクトのフォルダ `/` に取り込み、`analyze` が false でなければ書き込み可能なプログラムを解析します。チェックアウト前などで読み取り専用の未解析プログラムは、自動解析を省略して開き、`analysis="skipped"` とヒントを返します。この状態で `analyze=true` や `db.analyze()` を指定すると `READ_ONLY` になります。`--no-autosave` を指定しない限り、プログラムはオープン時の解析後、閉じるとき、サーバーの終了時に保存されます。`--read-only` は `db.analyze()` を含む `db` 経由の変更を拒否します。`open_program` に伴う取り込みと自動解析は行われます。

<a id="security"></a>

## セキュリティ

- `execute` は、サーバーのファイルとネットワークにアクセスできる状態で、サーバープロセス内で任意のPythonを実行します。無効にはできません。それを許容できる場所（Dockerイメージ、VM、自分の検体を扱う自分のアカウント）で動かしてください。
- `--read-only` と `--import-root` は誤操作を防ぎます。意図的に回避しようとするコードを封じ込めるものではありません。
- HTTPはループバックのままにしてください。公開する場合は、特定のアドレスで待ち受け、手前でTLSを終端し、ベアラートークンを必須にします。
- 秘密情報（`--ghidra-server-password-env`、`--bsim-password-env`、`--auth-token-env`）は起動時に一度だけ読み、Ghidraの起動前に環境から消します。実行されるコードが `os.environ` を見ても現れません。ただしプロセス内には残るため、JVMの中まで探すコードからは隠せません。必要最小限の権限のアカウントを使ってください。
- 悪性のバイナリは、Ghidraと同じくデータとして扱います。解析対象のプログラムをサーバーが実行することはありません。
