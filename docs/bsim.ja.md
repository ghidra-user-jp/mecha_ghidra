[English](bsim.md) | [日本語](bsim.ja.md) · [README](../README.ja.md)

# BSim

BSimのデータベースを設定すると、AIは、登録済みのバイナリの中から、目の前の関数に似た関数を検索できます。既知のライブラリのコード、検体の以前の亜種、過去に解析済みのコードを見つけるのに使えます。

切り替えのオプションや専用のツールはありません。`--bsim-url` を付けてサーバーを起動すると、`db.bsim` が使えるようになり、APIの要約と `search` に現れます。設定がなければどこにも現れません。

## 準備

```bash
export BSIM_PASSWORD='...'
uv run mecha_ghidra --bsim-url postgresql://bsim-reader@db.example:5432/malware --bsim-password-env BSIM_PASSWORD
uv run mecha_ghidra --bsim-url file:/data/bsim/corpus          # ローカルのH2データベースならパスワードは不要
```

使えるスキームはGhidraが対応するもので、`postgresql://`、`file:`（H2）、`elastic://`、`https://` です。パスワードは一度だけ読み、Ghidraの起動前に環境から消します。結果には現れません。`list_programs` と `db.bsim.url` が返すのは、パスワードを除いたURLです。`--bsim-url` にパスワードを書いた場合も同じです。

データベースの作成と管理には、Ghidra付属の `bsim` ツール（`support/bsim`）を使います。GhidraのBSimの文書を参照してください。

## 使い方

```python
db.bsim.status()     # reachable、database、description、executables、シグネチャの設定
db.bsim.query("FUN_00401040", similarity=0.7, max_matches=5)
db.bsim.query([f for f in db.functions if f.size >= 64][:200])
```

`query` は、問い合わせた関数ごとに一致した結果を返します。実行ファイルの名前、関数、アドレス、類似度、信頼度、アーキテクチャを含み、データベースに登録があれば実行ファイルのURLも含みます。開いているプログラム自身（登録されている場合）との一致には `same_program` が付きます。1回の呼び出しで問い合わせられるのは2,000関数まで、1関数あたりの一致は500件までです。`refs` を省略すると、プログラムの全関数を問い合わせます。

よくある作業には2つのレシピがあります。`recipe:bsim_similar`（類似関数の検索）と、`recipe:bsim_register`（開いているプログラムのシグネチャを、GhidraのBSim APIでデータベースに登録）です。

## セキュリティ上の注意

- AIには、用途に合った権限のデータベースアカウントを渡してください。検索だけなら読み取り専用にし、プログラムを登録させる場合に限って書き込み権限を付けます。
- Ghidra Serverのログインも設定している場合、BSimのログインが拒否されると、GhidraはGhidra Serverのパスワードで再試行しようとします。サーバーはこの再試行を止めるので、一方のパスワードがもう一方のサービスに送られることはありません。

## 検証した範囲

実際のH2データベースで、次を確認しました。データベースの作成、レシピによる演習用プログラムの登録、`status`、1関数・リスト・全関数の問い合わせ、存在しないデータベース、問い合わせの取り消しです。PostgreSQLのログインの経路は、Ghidraの実際のクライアントを、送信内容を記録する代用のサーバーに接続して確かめました。実際のPostgreSQLデータベースへの問い合わせと、Elasticsearchは未検証です。
