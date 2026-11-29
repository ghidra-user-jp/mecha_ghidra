# Mecha Ghidra

Code Mode方式のGhidra MCPサーバーです。操作ごとのツールを並べる代わりに、AIエージェントへ6つのツールを渡します。中心になる `execute` は、Ghidraの中で小さな型付きAPI（`db`）に対してPythonを実行します。デコンパイル、絞り込み、参照の追跡、注釈付けを1回の呼び出しで行えます。

[English](README.md) | [日本語](README.ja.md) · [はじめに](docs/usage.ja.md) · [設定](docs/configuration.ja.md) · [v1からの移行](docs/migration-v2.ja.md) · [リリース](https://github.com/ghidra-user-jp/mecha_ghidra/releases)

<img src="https://github.com/user-attachments/assets/0adbf0e3-4ad9-4a7b-87a6-62a2f9921bb7" alt="Mecha Ghidra" width="960" />

## なぜCode Modeか

同じモデルに同じリバースエンジニアリングの問題を解かせ、v1（操作ごとのツール）と、別の逆アセンブラ向けのCode Mode型サーバーを比べました。正答率は同等でした。一方、1問あたりのツール呼び出しは中央値で46.5回対17回、所要時間は5.1分対2.4分でした。差の原因は解析エンジンではなく、1関数ずつのデコンパイル、打ち切られた結果の読み直し、定型の確認呼び出しでした。

v2はこれらの原因を取り除きます。

- **ツールは6個、定義は約18,000文字。** v1.1.0の既定構成は58個、約117,000文字でした。
- **1回の呼び出しで複数の手順を実行する。** `execute` はループと絞り込みを行い、必要な結果だけを返します。変数は呼び出しをまたいで残ります。
- **APIはツール説明に載っている。** `db` の要約（約1,500トークン）を自動生成して `execute` に埋め込むので、モデルは名前を推測したり先に検索したりせずに書けます。
- **エラーに直し方が付く。** 属性名を誤ると「Did you mean: .address?」が返り、トランザクション外の書き込みには `db.write` を案内します。
- **結果は必ずJSONになり、大きさに上限がある。** 大きな結果は構造を保って切り、全体は次の呼び出しで使える `_` に残します。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture.dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture.svg">
  <img src="docs/assets/architecture.svg" alt="ヘッドレス構成では、MCPクライアントがMecha Ghidraを介してローカルのGhidraプロジェクトを解析します。BSimで類似関数を検索し、Ghidra Serverでプロジェクトを共有できます。">
</picture>

## ツール

| ツール | 役割 |
| --- | --- |
| `execute` | 開いているプログラムに対してPythonを実行する。解析も編集もここで行う |
| `search` | `db` API、レシピ、GhidraのAPI全体を調べる |
| `open_program` | ファイルを取り込んで自動解析する。またはプロジェクト内のプログラムを開く |
| `list_programs` | 開いているプログラム、プロジェクト内のファイル、実行中のジョブ、Ghidra ServerとBSimの状態 |
| `close_program` | プログラムを閉じる |
| `job` | `running` を返した呼び出しの結果を待つ、または取り消す |

```python
# execute 1回で、"password" を含む文字列と、それを使う関数のコードを取得する
hits = db.strings("password", xrefs=True)
users = {x.function for s in hits for x in s.xrefs if x.function}
{"strings": [(s.value, hex(s.address)) for s in hits], "code": db.decompile(sorted(users))}
```

## はじめる

| 環境 | 最初に読むページ |
| --- | --- |
| 手元にGhidraをインストールして使う | [ローカル導入と最初の解析](docs/usage.ja.md#local-setup) |
| Ghidra同梱のコンテナで使う | [Dockerガイド](docs/docker.ja.md) |
| 人が見ているGhidraのウィンドウで作業させる | [GUIでのライブ共有](docs/gui-live.ja.md) |

ローカル導入には、Python 3.10以上、[uv](https://docs.astral.sh/uv/getting-started/installation/)、使用する環境向けのネイティブデコンパイラを含むGhidra 12.2、JDK 25が必要です。詳しくは[前提環境](docs/usage.ja.md#requirements)を参照してください。

```bash
git clone https://github.com/ghidra-user-jp/mecha_ghidra.git
cd mecha_ghidra
uv sync
export GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra_12.2_PUBLIC

uv run mecha_ghidra doctor          # Ghidra、JDK、ネイティブデコンパイラを確認する
uv run mecha_ghidra --transport stdio
```

このコマンドをMCPクライアントに登録します（[設定例](docs/usage.ja.md#clients)）。接続後、`open_program` にバイナリのパスを渡すと取り込みと解析まで行われ、続けて `execute` で解析できます。

## セキュリティ

`execute` はサーバープロセスの中で任意のPythonを実行し、常に有効です。これはCode Modeの前提です。セキュリティ境界はサーバーではなく、プロセスまたはコンテナです。HTTPは既定でループバックのHostとOriginだけを受け付け、Dockerイメージは非rootユーザーで動きます。`--read-only` と `--import-root` は誤操作を防ぐためのもので、サンドボックスではありません。[セキュリティ](docs/configuration.ja.md#security)を参照してください。

## ドキュメント

- [はじめに](docs/usage.ja.md)：前提環境、クライアントの接続、最初の解析、`execute` の動作
- [設定](docs/configuration.ja.md)：オプション、接続方式、上限、セキュリティ
- [GUIでのライブ共有](docs/gui-live.ja.md)：GhidraのGUIの中で動かす
- [共有プロジェクト](docs/shared-projects.ja.md)と[BSim](docs/bsim.ja.md)
- [Docker](docs/docker.ja.md)
- [v1からの移行](docs/migration-v2.ja.md)
- [開発](docs/development.ja.md)：テスト、適合性検査、ネイティブデコンパイラのビルド、リリース
- [設計記録](docs/code-mode-design.ja.md)

## ライセンス

Apache-2.0です。[LICENSE](LICENSE)を参照してください。
