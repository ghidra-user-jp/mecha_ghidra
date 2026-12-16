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

応答期限（既定45秒）に実行中の呼び出しは `status: "running"` と `job_id` を返します。[長い呼び出し](#long-calls)を参照してください。

<a id="first-analysis"></a>

## 最初の解析

1. `open_program` にファイルのパスを渡すと、取り込み、Ghidraの自動解析、保存まで行い、プログラムの概要を返します。SHA-256 と指定した言語・コンパイラ・loader が一致する取り込み済みのプログラムを再利用します。複数一致すると `AMBIGUOUS_IMPORT` と候補が最大10件返るので、目的のプログラムをプロジェクト内のパスで開きます。別の条件で取り込むときは、元ファイルのパスと新しい条件を指定します。

   `.gzf` の復元時には、アーカイブの SHA-256 を元の実行ファイルの SHA-256 と別に記録します。同じアーカイブを再度開くと、復元後の編集も含めて既存のプログラムを再利用します。概要の `sha256` は元の実行ファイルの値です。アーカイブのハッシュが記録されていない以前の復元先は、プロジェクト内のパスで開いてください。

   ```json
   {"path": "/samples/sample.exe"}
   ```

   ```json
   {"status": "ok", "program": "/sample.exe", "format": "Portable Executable (PE)", "language": "x86:LE:32:default",
    "function_count": 296, "analyzed": true, "entry_points": ["entry@0x401e46"], "analysis": "completed", "imported": true}
   ```

2. `execute` でPythonを実行します。`db` APIはツールの説明に載っています。

   ```python
   {
       name: sorted({x.function for x in db.xrefs_to(name) if x.function})
       for name in ["CreateFileW", "WriteFile", "connect"]
       if name in [s.name for s in db.imports()]
   }
   ```

3. やり方が分からないときは `search` に尋ねます。該当する `db` のメソッド、レシピ、Ghidraのクラスが返ります。

## `execute` の動作

**使える名前。** `db`（API）、`program` / `currentProgram`（Ghidraの `Program`）、`flat`（`FlatProgramAPI`）、`monitor`（その呼び出しの `TaskMonitor`）、`programs`（開いている各プログラムの `db`）、`search(query)`、`_`（直前の結果）です。`from ghidra… import …` も使えます。変数、import、定義した関数は、クライアントの使用権（lease）とプログラムの組み合わせごとに残ります。

`programs[name]` で別のプログラムを参照すると、そのコードの実行が終わるまで対象を確保します。他の呼び出しが使用中なら `BUSY` が返るので、その終了後に再試行できます。編集は `execute` の実行スレッドか、その `db.write` コールバックで行います。別スレッドで計算した場合は、結果を実行スレッドへ返して編集します。フォルダを含むプロジェクトパスは指定先にだけ一致します。

**結果。** 最後の式の値を返します。最後に式がなければ変数 `result` の値を使います。`result` は実行の終了時に解放します。後で使う値は別の名前に代入してください。`print` の出力は `stdout` に入ります。モデルは JSON オブジェクト、Ghidra のオブジェクトは短い要約、未知の型は型名付きの文字列になります。UTF-8 で表せないサロゲートは `\udcff` のようにエスケープします。

**参照。** モデルのアドレスは通常、Python では整数、結果では16進表記です。複数のメモリ空間がある場合は `CODE:0020` や `EXTMEM:0020` のように空間名を含む文字列になります。そのまま `db.address` などに渡せます。関数、シンボル、相互参照（`Xref`）は取得元のプログラムの `db` で使います。他のプログラムに渡すと `PROGRAM_MISMATCH` になります。生の参照の取得元を確認できない場合は `BAD_REFERENCE` になります。`Xref` のまま渡すか、番地を指定するなら `xref.raw.getFromAddress()` か `xref.raw.getToAddress()` を使います。`db.rename` は一意の副ラベル名も選べます。同名のラベルや関数が複数ある場合は `AMBIGUOUS_SYMBOL` になり、`details.candidates` に最大6件の候補が入ります。完全修飾名、対象の `Symbol`、または番地を指定してください。空間名や `0x` を付けた有効な番地は名前より優先します。削除や置き換えで無効になったシンボル、関数、定義済み文字列（`String`）、データ（`Data`）、命令（`Instruction`）を参照すると `STALE_REFERENCE` になります。型の変更や Undo の後は対象を取り直してください。`function.set_signature` は既に改名した関数にも宣言中の名前を適用します。

`db.read_int` は指定幅を読めないと `MEMORY_UNREADABLE` を返します。読める範囲だけを取得するには `db.bytes` を使います。`db.disassemble` は件数が0以下なら空リスト、件数を省略した場合は関数の先頭なら関数全体、それ以外なら最大32命令を返します。`db.xrefs_to` は、構造体とその文字列フィールドなど検索範囲が重なっても同じ参照を1回だけ返します。異なるオペランドの参照は区別します。`db.xrefs_from` はデータ内なら指定した位置、命令内ならその命令の先頭を使います。`Xref.target` は参照に明示的に関連付けたシンボルを優先します。`db.callgraph` は同名の関数を `名前@アドレス` で区別します。

**大きさ。** `max_output_chars`（既定24,000文字）を超えると、リストの先頭や辞書の一部を表示します。省略したキーの一覧にも上限があります。表示を短縮したリストや辞書は、次の呼び出しで `_` から切り出せます。

イテレーターは1つにつき先頭200,000件までを取り込みます。続きがあるときは `truncated.iteration_limit` と `has_more` が付き、イテレーターを直接返した場合の `kept_items` は保持件数を示します。`_` に残るのは取り込んだ範囲の変換結果です。続きは元の処理を作り直して必要な範囲を切り出してください。`range` を直接返した場合は元の `range` が残ります。

辞書やリストの中のイテレーターも、取り込んだ内容を `_` に保持します。反復上限に達すると、直接返された Python ジェネレーターと、組み込みの `map`、`filter`、`zip`、`enumerate` が包むジェネレーターを明示的に閉じます。反復や明示的な終了処理で起きた例外は実行エラーになります。本体と終了処理が両方とも失敗した場合、本体のエラーを返し、終了時の診断を `error.hints` に追加します。独自のラッパーや `itertools` の内部で暗黙に閉じられる場合、終了例外が標準エラー出力にしか残らないことがあります。

表示を短縮する前の変換中も、実行期限と中止要求を確認します。1回の結果全体で、入れ子も含めて変換する値は1,000,000個、文字列はバイト列の16進表記や不正な文字のエスケープ後の長さを含めて合計67,108,864文字までです。同じ文字列も出現ごとに数えます。12段の深さに達したコンテナは `<list (max depth)>` のように型を表示して中身を省略します。上限を超えると `RESULT_TOO_LARGE` を返し、`_` は更新しません。大きなデータは変数に保存して `rows[:100]` のように一部を返してください。変換前に編集が確定している場合があるので、再実行の前に `changes` を確認してください。

JSON で同じ文字列になる辞書キーを含む場合は `RESULT_KEY_COLLISION` を返します。キーと値の組のリストにして返してください。2,048ビットを超える整数は16進文字列になります。表示幅に収まらない整数は16進表記の先頭を表示します。整数を直接返した場合、元の値は `_` に残ります。

**エラー。** 失敗は `status: "error"` の結果として返ります。自分のコードの部分だけのトレースバック、Javaの例外があればその内容、直し方のヒントを含みます。失敗より前に代入した通常の変数は残ります。エラーの `details` は失敗時点で JSON に変換するため、後から変数を書き換えても履歴には影響しません。エラーの整形中は `db` による編集を拒否します。変換できない詳細は省略し、元のエラーと確定済みの変更を返します。

<a id="long-calls"></a>

**長い呼び出し。** `timeout_seconds`（既定120）でコードを止めます。変数は残ります。応答期限の時点で実行中の呼び出しは `running` と `job_id` を返し、`job` で結果を待つか取り消します。同じプログラムの実行枠を応答期限までに確保できなければ、コードを実行せずに `busy` を返します。実行枠の待ち時間は `timeout_seconds` に含まれません。大きな結果の変換や送信で、応答の到着が期限を過ぎることがあります。

`stray_threads` には実行中に開始し、終了後も動いているスレッドの名前が載ることがあります。複数の実行が重なった場合、変数や実行関数からそのプログラムとの関連を確認できたものだけを表示します。

### プログラムの共有と、途切れた編集の照会

複数の `open_program` が並行した場合、成功した要求のうち、最後に受け付けたものをそのクライアントの既定の対象にします。その対象を閉じると、残ったプログラムについても同じ順序で選びます。要求の失敗や取り消し、別の `--open` の解析完了で、使用中の既定の対象が切り替わることはありません。

起動時のオープンを待っていた `execute` は、`--open` で開いたプログラムだけを対象にします。複数の要求で対象を省略した場合、同じ利用者の先行要求が選んだ起動対象を維持します。まだ選択していない起動対象の優先順は、解析の完了順にかかわらず起動時の指定順で決まります。同じパスの繰り返しや別名で同じプログラムを複数回開いた場合は、成功した最後の指定を使います。起動処理中に `list_programs` で `current` が表示された場合、ほかのプログラムの解析が完了しても、同じクライアントではその選択を維持します。一覧の取得だけではプログラムの使用権は取得しません。

一覧の取得が失敗した場合や `current` が `null` の場合、一覧によって既定の対象は変わりません。起動中に一覧だけを見たクライアントの選択は最大128件まで保持します。上限に達すると、新しいクライアントの一覧には `current: null` が返ります。編集先のプロジェクト内フルパスを指定するか、起動完了後に再度一覧を取得してください。

対象が処理中で、指定した `analyze=true` を実行できない場合は、処理が終わってから再試行してください。

起動前に受け付けた `execute` で短い名前を指定すると、`--open` の候補がそろうまで待ちます。`execute` や `close_program` が `STARTUP_PENDING` を返した場合は、プロジェクト内のフルパスを指定するか、登録完了後に再試行してください。同名の候補が複数あれば `AMBIGUOUS_PROGRAM` になります。`error.details.candidates` から目的のフルパスを選んでください。

照合したファイルと新たに読み込んだ内容が異なる場合は、プロジェクトに保存する前に `PROGRAM_CHANGED` を返します。入力ファイルの更新が終わったこととプロジェクトの内容を確認してから開き直してください。別名保存を行うと、ヘッドレスでも元のパスの使用権は失効します。以後は目的のパスで `open_program` を呼んでください。

別のクライアントも同じプログラムを開くと、Ghidra の編集結果を共有できます。変数と直前の結果は各クライアントに属します。`close_program` は自分の使用権を解放します。ヘッドレスでは、ほかのクライアントが同じプログラムを開いていても、変更を保存してから解放します（`save=false` を指定した場合と、`--no-autosave` で起動した場合を除く）。ほかのクライアントの呼び出しが実行中のときは保存を待たず、未保存のままであることを `note` で返します。`save=true` を明示した場合は `BUSY` を返します。最後のクライアントが `save=false` で閉じても、Ghidra 側でほかの処理がプログラムを保持していると、未保存の変更が残ることがあります。`note` と `unsaved` を確認してください。

HTTP では、サーバーは `mecha_lease` Cookie でクライアントを見分けます。Claude Code や Codex のように Cookie を保持しないクライアントでは、最初に受け取った `lease_id` を以後の呼び出しに毎回渡してください。Cookie も ID もない場合、`open_program` と `execute` に加え、`current` を表示した `list_programs` も `lease_id` と `lease_note` を返します。ID を省略すると別のクライアントとして扱われ、起動時の既定の対象が異なる場合があります。同じ ID を保持すると HTTP の再接続後も作業を再開できます。使用権と操作の ID は手元で管理してください。

HTTP のサーバーは、クライアントが去ったことを知る手段を持ちません。使用権と変数は `close_program` を呼ぶまで残るので、作業を終えたプログラムは閉じてください。GUI の stdio 中継は例外で、クライアントが終了すると使用権を自分で返します。

ヘッドレスで自動解析後や接続の解放時に保存が失敗した場合、サーバーの稼働中に対象をプロジェクト内のパスと `analyze=false` で開き直せます。保存の前に解析が確定していれば、`analysis="completed"`、`modified`、`unsaved` で結果を確認できます。変更内容を確認して `db.save()` で保存するか、破棄する場合はほかのクライアントが使っていないことを確認して `close_program(save=false)` で閉じてください。

編集の前に UUID を生成して `execute` の `operation_id` に渡すと、応答が途切れても `job(job_id=operation_id)` で照会できます。`open_program` と `close_program` にも指定できます。同じ ID・同じ引数の再送は元の結果を返し、異なる引数で同じ ID を使うと `OPERATION_ID_CONFLICT` になります。`lease_id` を指定した場合は再送時も同じ値を渡し、初回に省略した場合は再送時も省略します。

`close_program` には `program` と `operation_id` を指定し、再送時も両方を変えないでください。対象を省略すると、各要求を受け付けた時点の既定プログラムを選びます。操作 ID がない再送は別の終了要求として扱われ、次のプログラムを閉じることがあります。保存・破棄を始める前に待機中の終了要求を取り消すと、使用権と未保存の変更は残ります。開始済みの保存は結果を確認してください。

`job` の `wait_seconds` には履歴の照会待ちを含みます。初回の登録中に取り消しを要求して `status="running"`、`phase="registering"` が返ったら、同じ操作 ID で後から結果を確認してください。その ID で再送しても取り消しは有効です。履歴に書き込めない間はサーバーのメモリで取り消しを保持します。書き込めないままサーバーが終了した場合、再起動後は再送の前に対象の状態を確認してください。

Cookie なしの初回応答を取り逃がしても、ジョブがメモリにある間は同じ操作 ID での再送や `job` で元の `lease_id` を取得できます。永続履歴には使用権を保存しません。旧版は再送の照合時に `lease_id` を除外していたため、更新後に使用権を明示して再送すると `OPERATION_ID_CONFLICT` になる場合があります。旧版で受け付けた操作は `job(job_id=operation_id)` で照会してください。

割り込み後もワーカーが動いている間は `running` と `still_running=true` が返ります。同じ ID で終了まで追跡でき、最終応答でタイムアウト・取り消しと観測できた変更を確認できます。再起動後は、プロジェクトの隣にある `.<project>.mecha-operations.sqlite3` の記録から対象・最終状態・観測済みの編集と保存の件数を照会します。サーバーの動作中は、同じ場所に `-wal` と `-shm` の付いた作業ファイルができます。記録は30日間保持し、それより古いものは次の起動時に削除します。最終記録より先にプロセスが終了した場合は `OPERATION_OUTCOME_UNKNOWN` になります。新しい編集を送る前にプログラムの状態を確認してください。`job(job_id=operation_id, action="history")` では、記録した編集と保存を短い説明付きで時系列に確認できます。続きがある場合は `next_offset` を `offset` に渡すと次の50件を取得できます。再起動後に作業を続けるには、新しい操作 ID でプログラムを開き直します。履歴に保存するのはメタデータです。Ghidra API を直接使った編集は `db` の操作別件数に含まれない場合があります。

他のプログラムを `programs` 経由で編集した場合、`peer_unsaved` に変更先ごとの未保存状態が入ります。`unsaved` は実行対象か変更先に未保存の変更があれば true です。詳細な履歴を記録できなかった場合は `journal_error` と `effects` を確認してください。成功した編集や保存を重ねて実行しないよう、再試行前に対象の状態を確認します。

### raw イメージと API の検索

raw ファイルでは言語と `loader="BinaryLoader"` を指定します。`image_base` と `entry_point` には整数または `0x` 文字列で絶対番地を渡せます。配置と開始点は自動解析の前に適用されます。開始点にはロード範囲内の番地を指定します。既定で0番地に配置された raw イメージは `image_base=0` でも開けます。同じバイト列でも配置や開始点を変えて取り込むと、別のプログラムになります。

取り込み後に再配置したり開始点を削除したりすると、元の指定で再利用する際に `IMPORT_OPTIONS_MISMATCH` になることがあります。現在の配置を確認するには、`image_base` と `entry_point` を省略してプロジェクト内のフルパスで開いてください。指定した開始点が外部開始点として残っていれば、`entry_point` に現在の番地が表示されます。

GZF の復元時は元の言語とコンパイラを維持します。異なる `language` や `compiler` を指定すると、新しいコピーを保存する前に `IMPORT_OPTIONS_MISMATCH` を返します。raw イメージを保存した GZF に `image_base` だけを指定すると、記録された開始点も移動します。`entry_point` だけを指定すると、元のベースを維持します。同じコピーを再利用するには、同じオプションで開いてください。

先頭のメモリブロックがイメージベースより後にある GZF も、その間隔を保って復元します。旧バージョンで保存したコピーの配置指定を確認できない場合、GZF から新しいコピーを作ります。以前の編集を引き継ぐには、既存のコピーのプロジェクト内フルパスを指定してください。

`db.types.get` と `db.types.apply` は `Demo` と `Demo.conflict` を区別します。指定した型がない場合、`get` は `None` を返し、`apply` は既存データを変更せずに `TYPE_NOT_FOUND` を返します。同名の型が複数のカテゴリにあるときは `AMBIGUOUS_TYPE` の `error.details.candidates` からフルパスを選んでください。

Java メソッドの検索結果には、同じ宣言を再度取得できる完全修飾の `id` が付きます。`Program.startTransaction` のような検索は継承元も調べ、宣言元を `declared_by` に返します。定義済み文字列の検索は値全体が対象です。型の詳細は `member_count` と全メンバーを持ちます。応答の文字数上限を超えた場合は、型モデルを返した直後に `_.members[400:450]` のように切り出せます。

## 書き込み

- `db` の書き込みメソッド（`db.rename`、`db.set_comment`、`function.rename`、`function.set_signature`、`db.types.apply` など）は、1回が1つの短いトランザクションで、`Mecha: …` という名前のundo 1段になります。
- `db.write("説明", fn)` は1つのプログラムで `fn()` を実行し、例外が外へ出るとそのトランザクションの編集を巻き戻します。入れ子の `db.write` は外側のトランザクションに参加します。内側の例外を外側で捕捉した場合、内側の編集だけが自動的に取り消されることはありません。
- コールバックは編集を同期的に完了させてください。イテレーター、コルーチン、走査方法を独自に定義したコンテナ、独自の `to_wire()` を持つオブジェクトを返すと、辞書やリストの中でも `BAD_ARGUMENT` になります。独自の変換や通常の `list`、`dict` への変換はコールバック内で行ってください。`db` のモデルはそのまま返せます。編集はコールバック本体で行ってください。結果の回収処理以外でジェネレーターを閉じる際は、`finally` から新しい編集を開始できません。別プログラムへの `db` の書き込みやデコンパイルはコールバックの外で行います。子トランザクションの中止などで確定できない場合は `TRANSACTION_NOT_COMMITTED` になります。
- `db.write` の外でGhidraのAPIを直接使って書くと `NoTransactionException` になります。ヒントが対処を示します。
- `db.undo()` は `db` を通じて行った変更を取り消します。複数段の undo の途中で中止すると次の段に入る前に止まり、途中でエラーが起きた場合も、取り消し済みの段数が `changes` に載ります。
- `program.startTransaction` で開始したトランザクションを閉じ忘れると、結果に `open_transaction` が載ります。ヘッドレスでは、所有者がトランザクションを終了するまで `db` の書き込みと開き直し時の自動解析を拒否します。`db.rollback_open_transaction()` は複数のオブジェクトが共有するトランザクションを破棄できない場合や、破棄を確認できない場合に `OPEN_TRANSACTION` を返します。GUI では自分で開始したトランザクションだけを `program.endTransaction(id, False)` で破棄します。
- 変更がプロジェクトに保存されるのは、`db.save()` を呼んだとき、プログラムを閉じたとき、サーバーを止めたときです（ヘッドレスの場合）。`close_program` で保存に失敗するとセッションが開いたままになり、編集の回収、保存の再試行、`save=false` での明示的な破棄ができます。

## レシピとリソース

`search` は約30件のレシピを返します。よくある作業（概要の把握、インポート関数の呼び出し元、文字列から関数へ、呼び出しの引数、暗号の定数、一括リネームなど）の、テスト済みのコード例です。作業を言葉で尋ねるか、`recipe:<名前>` を指定するとコードが返ります。同じ内容はMCPのリソースとしても読めます（`ghidra://docs/api`、`ghidra://docs/recipes`、`ghidra://docs/recipes/{name}`）。
