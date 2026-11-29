[English](development.md) | [日本語](development.ja.md) · [README](../README.ja.md)

# 開発

## 構成

```
src/mecha_ghidra/
  cli.py config.py errors.py
  server/   MCPの入出力。6つのツール、結果の整形、接続方式（MCP SDKをimportするのはここだけ）
  runtime/  JVMの起動、Backendの境界、ヘッドレスのバックエンド、プログラムごとのセッション、実行エンジン、ジョブ
  api/      モデルが書くコードが使う db API（JVMなしでimportできる）
  docs/     APIの要約、検索の索引、recipes/
  gui/      GUIのバックエンド。起動、Swingとの境界、常駐プロセス、登録情報、stdioの中継
tests/      unit/ wire/ runtime/ gui/ docker/ conformance/
```

`runtime/backend.py` が、実行エンジンと「プログラムを所有する側」の境界です。`api/` が見るのはセッションのオブジェクトだけで、バックエンドの型は知りません。

## 確認

```bash
uv sync --extra dev
uv run ruff check src tests && uv run ruff format --check src tests
uv run pytest -q                      # 単体テストと結線テスト。Ghidraは不要
```

| テスト | 有効にする方法 | 必要なもの |
| --- | --- | --- |
| `tests/unit`、`tests/wire` | 常に実行 | なし（偽のバックエンド、メモリ上のストリームと実際のHTTP待ち受けに接続するSDKのクライアント） |
| `tests/runtime` | `GHIDRA_RUNTIME_VALIDATION=1` | `GHIDRA_INSTALL_DIR`、JDK 25、ネイティブデコンパイラ |
| `tests/gui` | `GHIDRA_GUI_VALIDATION=1` | 上記と画面。Ghidraのウィンドウが開く |
| `tests/docker` | `MECHA_GHIDRA_DOCKER_IMAGE=<タグ>` | Dockerとビルド済みのイメージ |
| `tests/conformance`（公式スイート） | `MCP_CONFORMANCE_VALIDATION=1` | Node（`npx`） |

実Ghidraのテストは、Ghidra同梱の演習用プログラム（`tests/fixtures/ghidra/WinHelloCPP.exe`）を使い捨てのプロジェクトに取り込みます。`db` の全メソッド、書き込みモデル、全レシピ、stdioとHTTPでのサーバーの通しを確認します。

変更を報告するときは、どのテストを実行したかを書いてください。Ghidraなしで「テストが通った」ことは、「Ghidraで検証した」ことを意味しません。

## APIを変更するとき

- `Database`、`Functions`、`Function`、`Types` の公開メソッドには、最初の1文だけで意味が通るdocstringを付けます。その1文が検索結果の要約になります。シグネチャは要約に自動で載ります。シグネチャだけで足りないときに限り、`docs/digest.py` の `NOTES` に1行足します。
- 要約は `execute` のツール説明の一部です。要約の大きさの上限は `tests/unit/test_docs.py` が、`tools/list` 全体の上限は `tests/wire/test_server.py` が固定しています。上限を引き上げるには理由が必要です。
- Javaのクラスは関数の中でimportします。`api/` をJVMなしでimportできるようにするためです。ツール一覧はGhidraの起動前に作ります。
- レシピは `docs/recipes/` のファイルです。docstring（題名、補足、任意の `Requires: write, gui, shared, bsim` 行）の後に、式で終わるコードを書きます。任意機能を必要としないレシピは、実Ghidraのテストがすべて実行します。
- デバッグで得た規則（JVMのフラグ、プログラムの開き方、トランザクションの扱い、GUIのスレッド）は、該当箇所のコメントに理由とともに書いてあります。コードを移すときも理由を残してください。

## MCPの適合性検査

`tests/conformance/run.py` は、スイート用のフィクスチャを足した実際のサーバークラスを起動し、版を固定した公式スイートを両方の仕様改訂について実行します。`expected-failures-<改訂>.yml` には、このサーバーが意図的に実装しない機能（sampling、roots、logging、旧方式のelicitation、リソースの購読）のシナリオを、理由とともに列挙しています。それ以外の失敗があるとき、または列挙したシナリオが通るようになったとき、実行は失敗します。

<a id="native-builds"></a>

## ネイティブデコンパイラのビルド

| プラットフォーム | コマンド |
| --- | --- |
| Linux ARM64 | `./scripts/build_linux_arm64_decompiler.sh` |
| Apple Silicon macOS | `./scripts/build_decompiler_natives.sh --platform mac_arm_64` |
| Intel macOS | `./scripts/build_decompiler_natives.sh --platform mac_x86_64` |

各ビルドは、追加ファイルのアーカイブ、追加済みのGhidraのZIP、それぞれの `.sha256` を `dist/` に生成します。[リリースワークフロー](../.github/workflows/release-decompiler-natives.yml)は、ネイティブのhosted runnerでこれらをビルドします。

## リリース手順

1. 上の確認を行います。変更に関係する実Ghidraのテストも含めます。
2. タグを作る前に `release-decompiler-natives` を手動で実行し、artifactを検証します。
3. [ghidra_release.env](../scripts/ghidra_release.env)にそのrunを記録します。ネイティブファイルが変わった場合は、そこと[Dockerfile](../Dockerfile)の固定ハッシュを更新します。
4. タグを作ります。タグのビルドは検証済みのネイティブZIPを再利用し、Pythonパッケージを作り直します。
5. リリースの添付（2つのZIPとソース配布物）を確認します。PyPIへの公開はリリースに含めません。

## ドキュメント

英語と日本語を同時に更新し、ほかのページから参照されるアンカーを維持します。READMEには、プロジェクトの概要と次に読むページを書きます。手順は各ガイドに、正確な引数はツールのスキーマと `mecha_ghidra --help` に置きます。
