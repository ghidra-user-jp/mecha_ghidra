[English](usage.md) | [日本語](usage.ja.md) · [README](../README.ja.md)

# はじめに

<a id="requirements"></a>

## 前提環境

| 項目 | 必要なもの |
| --- | --- |
| Python | 3.10以上 |
| パッケージ管理 | [uv](https://docs.astral.sh/uv/getting-started/installation/) |
| Ghidra | 12.2。使用するOS・CPU向けのネイティブデコンパイラを含むもの |
| Java | JDK 25以上（Ghidra 12.2の要件） |
| MCPクライアント | stdioまたはStreamable HTTPに対応したもの |

このリポジトリがビルド対象にするGhidraの版は、[ghidra_release.env](../scripts/ghidra_release.env)で固定しています。

<a id="native-decompiler-artifacts"></a>

### ネイティブデコンパイラ

Ghidra 12.2の公式ZIPには、Linux ARM64とmacOS向けのネイティブデコンパイラが含まれていません。[Mecha Ghidraのリリース](https://github.com/ghidra-user-jp/mecha_ghidra/releases)から次のどちらかを使ってください。

| 配布物 | 用途 |
| --- | --- |
| `ghidra_12.2_decompiler_natives_all.zip` | ネイティブファイルを追加済みのGhidra一式 |
| `ghidra_decompiler_natives_all.zip` | 既存のGhidra 12.2へ展開する追加ファイル |

追加先は `Ghidra/Features/Decompiler/os/{linux_arm_64,mac_arm_64,mac_x86_64}/` で、`decompile` と `sleigh` を置きます。実行中の環境向けのファイルがあるかどうかは `mecha_ghidra doctor` が報告します。自分でビルドする場合は[ネイティブビルド](development.ja.md#native-builds)を参照してください。

<a id="local-setup"></a>

## ローカル導入

```bash
git clone https://github.com/ghidra-user-jp/mecha_ghidra.git
cd mecha_ghidra
uv sync
export GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra_12.2_PUBLIC
uv run mecha_ghidra doctor
```

`doctor` は、Ghidraの版、`JAVA_HOME` が指すJDK、ネイティブデコンパイラ、`search` が索引に使うJavadocのアーカイブを確認します。Ghidraは起動しません。

サーバーは、stdio（クライアントが起動する）またはHTTP（自分で起動する）で動かします。

```bash
uv run mecha_ghidra --transport stdio
uv run mecha_ghidra --transport http --port 8081
```

`--project-location` を省略すると、Ghidraのプロジェクトは `~/.mecha_ghidra/projects` に置かれます。1つのプロジェクトを開けるのは1プロセスだけです。同じプロジェクトで2つ目のサーバーを起動すると、その旨のエラーで起動時に止まります。別の `--project-name` を指定してください。

<a id="clients"></a>

## クライアントの接続

**Codex**（`~/.codex/config.toml`）。HTTPの場合とstdioの場合です。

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

**Claude Code**：

```bash
claude mcp add --transport http mecha_ghidra http://127.0.0.1:8081/mcp
```

**OpenCode v2（HTTP）**。Mecha Ghidra をポート 8081 で起動し、OpenCode を使うプロジェクトの `opencode.jsonc` に次の設定を追加します。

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

プロジェクト内で `opencode mcp list` を実行すると接続を確認できます。この例では接続、ツール一覧などの取得、ツール実行のタイムアウトをそれぞれ120秒に設定します。[OpenCode の MCP 設定](https://opencode.ai/docs/mcp-servers/#timeouts)

クライアントはstdioのサーバーに最小限の環境変数しか渡しません。`GHIDRA_INSTALL_DIR` は（JDKがシステムの既定でなければ `JAVA_HOME` も）クライアントの設定に書いてください。

応答期限（既定45秒）より長くかかる呼び出しは、クライアント側のタイムアウトに掛かる前に `status: "running"` と `job_id` を返します。[長い呼び出し](#long-calls)を参照してください。

<a id="first-analysis"></a>

## 最初の解析

1. `open_program` にファイルのパスを渡すと、取り込み、Ghidraの自動解析、保存まで行い、プログラムの概要を返します。SHA-256 と指定した言語・コンパイラ・loader が一致する取り込み済みのプログラムを再利用します。別の条件で取り込むときは、元ファイルのパスと新しい条件を指定します。

   ```json
   {"path": "/samples/sample.exe"}
   ```

   ```json
   {"status": "ok", "program": "/sample.exe", "format": "Portable Executable (PE)", "language": "x86:LE:32:default",
    "function_count": 296, "analyzed": true, "entry_points": ["entry@0x401e46"], "analysis": "completed", "imported": true}
   ```

2. `execute` でPythonを実行します。`db` APIはツールの説明に載っています。

   ```python
   {name: sorted({x.function for x in db.xrefs_to(name) if x.function})
    for name in ["CreateFileW", "WriteFile", "connect"] if name in [s.name for s in db.imports()]}
   ```

3. やり方が分からないときは `search` に尋ねます。該当する `db` のメソッド、レシピ、Ghidraのクラスが返ります。

## `execute` の動作

**使える名前。** `db`（API）、`program` / `currentProgram`（Ghidraの `Program`）、`flat`（`FlatProgramAPI`）、`monitor`（その呼び出しの `TaskMonitor`）、`programs`（開いている各プログラムの `db`）、`search(query)`、`_`（直前の結果）です。`from ghidra… import …` も使えます。変数、import、定義した関数は、クライアントの使用権（lease）とプログラムの組み合わせごとに残ります。

`programs[name]` で別のプログラムを参照すると、そのコードの実行が終わるまで対象を確保します。他の呼び出しが使用中なら `BUSY` が返るので、その終了後に再試行できます。編集は `execute` の実行スレッドか、その `db.write` コールバックで行います。別スレッドで計算した場合は、結果を実行スレッドへ返して編集します。フォルダを含むプロジェクトパスは指定先にだけ一致します。

**結果。** 最後の式の値です。なければ `result` という名前の変数の値です。`print` の出力は `stdout` として返ります。どんな値でもJSONになります。モデルはアドレスを16進表記にしたオブジェクト、Ghidraのオブジェクトは短い要約、未知の型は型名付きの文字列になります。

**大きさ。** 予算（24,000文字、`max_output_chars`）を超える結果は、構造を保って切ります。リストは先頭の要素を残して総数を示し、`{名前: コード}` の辞書は関数単位で残して、残りの名前を列挙します。全体は `_` に残るので、次の呼び出しで切り出しや絞り込みができます。

**エラー。** 失敗は `status: "error"` の結果として返ります。自分のコードの部分だけのトレースバック、Javaの例外があればその内容、直し方のヒントを含みます。失敗より前に代入した変数は残ります。

<a id="long-calls"></a>

**長い呼び出し。** `timeout_seconds`（既定120）でコードを止めます。変数は残ります。応答期限の時点で実行中の呼び出しは `running` と `job_id` を返し、`job` で結果を待つか取り消します。プログラムが処理中のあいだ、同じプログラムへの別の呼び出しは期限まで待ち、それでも空かなければ `busy` を返します。ほかのプログラムには影響しません。

### プログラムの共有と、途切れた編集の照会

`open_program` で開いたプログラムが、そのクライアントの既定の対象になります。別のクライアントも同じプログラムを開くと、Ghidra の編集結果を共有できます。変数と直前の結果は各クライアントに属します。`close_program` は自分の使用権を解放します。ヘッドレスでは、ほかのクライアントが同じプログラムを開いていても、変更を保存してから解放します（`save=false` を指定した場合と、`--no-autosave` で起動した場合を除く）。ほかのクライアントの呼び出しが実行中のときは保存を待たず、未保存のままであることを `note` で返します。`save=true` を明示した場合は `BUSY` を返します。プログラムの破棄は、最後の使用権を閉じたときに行います。

HTTP では、サーバーは `mecha_lease` Cookie でクライアントを見分けます。Claude Code や Codex のように Cookie を保持しないクライアントでは、`open_program` が返す `lease_id` を以後の呼び出しに毎回渡します。`lease_id` を付けずに届いた `open_program` と `execute` の結果には、渡すべき `lease_id` と、その旨を伝える `lease_note` が付きます。渡し忘れた呼び出しからは開いているプログラムが見えず、`PROGRAM_NOT_OPEN` のヒントと `list_programs` の `lease_note` が `lease_id` を渡すよう案内します。同じ ID を保持すると HTTP の再接続後も作業を再開できます。使用権と操作の ID は手元で管理してください。

HTTP のサーバーは、クライアントが去ったことを知る手段を持ちません。使用権と変数は `close_program` を呼ぶまで残るので、作業を終えたプログラムは閉じてください。GUI の stdio 中継は例外で、クライアントが終了すると使用権を自分で返します。

編集の前に UUID を生成して `execute` の `operation_id` に渡すと、応答が途切れても `job(job_id=operation_id)` で照会できます。`open_program` と `close_program` にも指定できます。同じ ID・同じ引数の再送は元の結果を返し、異なる引数で同じ ID を使うと `OPERATION_ID_CONFLICT` になります。

割り込み後もワーカーが動いている間は `running` と `still_running=true` が返ります。同じ ID で終了まで追跡でき、最終応答でタイムアウト・取り消しと観測できた変更を確認できます。再起動後は、プロジェクトの隣にある `.<project>.mecha-operations.sqlite3` の記録から対象・最終状態・観測済みの編集と保存の件数を照会します。サーバーの動作中は、同じ場所に `-wal` と `-shm` の付いた作業ファイルができます。記録は30日間保持し、それより古いものは次の起動時に削除します。最終記録より先にプロセスが終了した場合は `OPERATION_OUTCOME_UNKNOWN` になります。新しい編集を送る前にプログラムの状態を確認してください。`job(job_id=operation_id, action="history")` では、記録した編集と保存を短い説明付きで時系列に確認できます。続きがある場合は `next_offset` を `offset` に渡すと次の50件を取得できます。再起動後に作業を続けるには、新しい操作 ID でプログラムを開き直します。履歴に保存するのはメタデータです。Ghidra API を直接使った編集は `db` の操作別件数に含まれない場合があります。

### raw イメージと API の検索

raw ファイルでは言語と `loader="BinaryLoader"` を指定します。`image_base` と `entry_point` には整数または `0x` 文字列で絶対番地を渡せます。配置と開始点は自動解析の前に適用されます。開始点にはロード範囲内の番地を指定します。同じバイト列でも配置や開始点が異なれば別のプログラムになります。

Java メソッドの検索結果には、同じ宣言を再度取得できる完全修飾の `id` が付きます。`Program.startTransaction` のような検索は継承元も調べ、宣言元を `declared_by` に返します。定義済み文字列の検索は値全体が対象です。型の詳細は `member_count` と全メンバーを持ちます。応答の文字数上限を超えた場合は、型モデルを返した直後に `_.members[400:450]` のように切り出せます。

## 書き込み

- `db` の書き込みメソッド（`db.rename`、`db.set_comment`、`function.rename`、`function.set_signature`、`db.types.apply` など）は、1回が1つの短いトランザクションで、`Mecha: …` という名前のundo 1段になります。
- `db.write("説明", fn)` は `fn()` を1つのトランザクションで実行し、例外が出たら全体を巻き戻します。複数の編集をまとめるときと、GhidraのAPIを直接使って書くときに使います。この中ではデコンパイルしないでください。
- `db.write` の外でGhidraのAPIを直接使って書くと `NoTransactionException` になります。ヒントが対処を示します。
- `db.undo()` は `db` を通じて行った変更を取り消します。各呼び出しの結果には、確定した変更が `changes` として載ります。
- コードがトランザクションを閉じ忘れた場合（`program.startTransaction` だけ呼んだ場合）、結果に `open_transaction` が載り、`db` の書き込みは拒否されます。そのトランザクションを終了するか、`db.rollback_open_transaction()` で破棄してください。
- 変更がプロジェクトに保存されるのは、`db.save()` を呼んだとき、プログラムを閉じたとき、サーバーを止めたときです（ヘッドレスの場合）。`close_program` で保存に失敗するとセッションが開いたままになり、編集の回収、保存の再試行、`save=false` での明示的な破棄ができます。

## レシピとリソース

`search` は約30件のレシピを返します。よくある作業（概要の把握、インポート関数の呼び出し元、文字列から関数へ、呼び出しの引数、暗号の定数、一括リネームなど）の、テスト済みのコード例です。作業を言葉で尋ねるか、`recipe:<名前>` を指定するとコードが返ります。同じ内容はMCPのリソースとしても読めます（`ghidra://docs/api`、`ghidra://docs/recipes`、`ghidra://docs/recipes/{name}`）。
