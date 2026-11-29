[English](docker.md) | [日本語](docker.ja.md) · [README](../README.md)

# Docker

The image contains Ghidra 12.2, JDK 25 and the server, and serves MCP over HTTP on port 8081.

## Build and run

```bash
./build_docker_image.sh                       # linux/amd64, tag mecha_ghidra:local
DOCKER_PLATFORM=linux/arm64 docker compose up --build    # Apple Silicon and other ARM64 hosts
docker compose up --build                     # linux/amd64
```

`build_docker_image.sh --platform linux/arm64 --tag NAME` builds one image. The Ghidra archive and, for ARM64, the native decompiler overlay are downloaded during the build and checked against the hashes pinned in [ghidra_release.env](../scripts/ghidra_release.env).

`docker-compose.yml` publishes the endpoint on `127.0.0.1:8081` only and mounts:

| Mount | Purpose |
| --- | --- |
| `./samples` → `/samples` (read-only) | Files `open_program` may import |
| `./exports` → `/data/exports` | A writable place for files that executed code writes |
| volume `ghidra-projects` → `/data/projects` | The Ghidra project, kept between runs |

Connect a client to `http://127.0.0.1:8081/mcp` ([examples](usage.md#clients)) and open a sample with `open_program {"path": "/samples/<file>"}`.

## Default command

```text
mecha_ghidra --project-location /data/projects --project-name default --import-root /samples
             --transport http --host 0.0.0.0 --port 8081 --path /mcp
```

To add options, override the command in Compose with the full list. For a shared project or BSim add `--ghidra-server-user NAME --ghidra-server-password-env GHIDRA_SERVER_PASSWORD` or `--bsim-url URL --bsim-password-env BSIM_PASSWORD`; Compose passes those two variables through.

## Stopping

`docker compose stop` sends SIGTERM: the server cancels running jobs (a cancelled analysis is rolled back), saves and closes the open programs and exits with status 143. The stop grace period is 120 s so a large program can be saved.

## Security

The container is the security boundary for `execute`: a non-root user (uid 10001), the mounted directories, and a port published on loopback. Do not publish the port more widely without TLS and `--auth-token-env`. The server listens on `0.0.0.0` inside the container but still accepts only loopback `Host` and `Origin` headers.
