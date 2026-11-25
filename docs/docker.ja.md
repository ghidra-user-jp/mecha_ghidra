[English](docker.md) | [日本語](docker.ja.md) · [README](../README.ja.md)

# Docker

イメージにはGhidra 12.2、JDK 25、サーバーが入っており、ポート8081でMCPをHTTPで提供します。

## ビルドと起動

```bash
./build_docker_image.sh                       # linux/amd64、タグは mecha_ghidra:local
DOCKER_PLATFORM=linux/arm64 docker compose up --build    # Apple SiliconなどARM64のホスト
docker compose up --build                     # linux/amd64
```

`build_docker_image.sh --platform linux/arm64 --tag NAME` でイメージを1つビルドできます。Ghidraのアーカイブと、ARM64の場合のネイティブデコンパイラの追加ファイルは、ビルド中にダウンロードし、[ghidra_release.env](../scripts/ghidra_release.env)に固定したハッシュと照合します。

`docker-compose.yml` は接続先を `127.0.0.1:8081` だけに公開し、次をマウントします。

| マウント | 用途 |
| --- | --- |
| `./samples` → `/samples`（読み取り専用） | `open_program` が取り込めるファイル |
| `./exports` → `/data/exports` | 実行したコードがファイルを書き出すための書き込み可能な場所 |
| ボリューム `ghidra-projects` → `/data/projects` | Ghidraのプロジェクト。実行をまたいで保持する |

クライアントを `http://127.0.0.1:8081/mcp` に接続し（[設定例](usage.ja.md#clients)）、`open_program {"path": "/samples/<ファイル>"}` で検体を開きます。

## 既定のコマンド

```text
mecha_ghidra --project-location /data/projects --project-name default --import-root /samples
             --transport http --host 0.0.0.0 --port 8081 --path /mcp
```

オプションを足すには、Composeでコマンド全体を上書きします。共有プロジェクトやBSimを使う場合は、`--ghidra-server-user NAME --ghidra-server-password-env GHIDRA_SERVER_PASSWORD` や `--bsim-url URL --bsim-password-env BSIM_PASSWORD` を足します。この2つの環境変数はComposeがコンテナに渡します。

## 停止

`docker compose stop` はSIGTERMを送ります。サーバーは実行中のジョブを取り消し（取り消された解析は巻き戻します）、開いているプログラムを保存して閉じ、終了コード143で終了します。大きなプログラムを保存できるよう、停止の猶予は120秒にしています。

## セキュリティ

`execute` に対するセキュリティ境界はコンテナです。非rootユーザー（uid 10001）、マウントしたディレクトリ、ループバックに公開したポートで構成されます。TLSと `--auth-token-env` なしでポートを広く公開しないでください。サーバーはコンテナ内で `0.0.0.0` で待ち受けますが、受け付ける `Host` と `Origin` はループバックだけです。
