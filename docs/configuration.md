[English](configuration.md) | [日本語](configuration.ja.md) · [README](../README.md)

# Configuration

Everything is a command-line option; `mecha_ghidra --help` lists them. The only environment variables read are `GHIDRA_INSTALL_DIR`, the JDK variables Ghidra itself uses (`JAVA_HOME`), and the variables you name for secrets.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--ghidra-path` | `$GHIDRA_INSTALL_DIR` | Ghidra installation |
| `--backend headless\|gui` | `headless` | Own project, or [inside a Ghidra GUI](gui-live.md) |
| `--project-location` | `~/.mecha_ghidra/projects` | Project directory, or the path of a `.gpr` file |
| `--project-name` | `mecha` | Project name (ignored when a `.gpr` path is given) |
| `--open PATH` | none | Open a file or project program at start-up (repeatable) |
| `--import-root DIR` | anywhere | `open_program` imports only from under this directory (repeatable) |
| `--read-only` | off | Refuse `db` writes, `db.write` and `db.save` |
| `--no-autosave` | off | Do not save programs on close and at exit |
| `--transport stdio\|http` | `stdio` | MCP transport |
| `--host`, `--port`, `--path` | `127.0.0.1`, `8081`, `/mcp` | HTTP listener |
| `--auth-token-env VAR` | none | Require `Authorization: Bearer <value of VAR>` |
| `--default-timeout` | 120 | `execute` timeout in seconds |
| `--max-timeout` | 3600 | Upper bound for `timeout_seconds` |
| `--reply-deadline-seconds` | 45 | Return `running` for active work or `busy` when waiting for a worker (0 waits indefinitely for a worker) |
| `--max-output-chars` | 24000 | Default result budget |
| `--ghidra-server-user`, `--ghidra-server-password-env` | none | [Shared project](shared-projects.md) login |
| `--bsim-url`, `--bsim-password-env` | none | [BSim](bsim.md) database |
| `--log-level` | `INFO` | Logging to stderr |

Commands: `mecha_ghidra` (serve), `mecha_ghidra api` (print the API summary the model sees), `mecha_ghidra doctor` (check the installation).

<a id="transports"></a>

## Transports

**stdio.** The client starts and stops the server. Start-up does not block the handshake: `tools/list` answers at once, and calls that need Ghidra wait at most the reply deadline and then answer `STARTUP_PENDING`.

**Streamable HTTP.** The MCP transport is stateless. The server associates each client with an application lease using an HTTP cookie or the explicit `lease_id` tool argument. With a client that keeps no cookies (Claude Code, Codex), the model passes `lease_id` with every call. Live results are held in memory, and operation receipts in the project’s SQLite journal for 30 days. A short call gets a JSON response; a call that reports progress gets a stream. Over HTTP a client's `notifications/cancelled` does not reach the server (the SDK drops it), so long work is cancelled with the `job` tool. A dropped connection cancels the call it carried.

Only loopback `Host` and `Origin` values are accepted unless `--host` is a specific address, also when the server listens on `0.0.0.0` in a container. This is what stops a web page from reaching the server through DNS rebinding.

## Limits and long calls

`timeout_seconds` limits how long the code runs. `--reply-deadline-seconds` starts when the server accepts the request. If `execute` cannot get a worker by that deadline, it returns `busy` without running the code. A value of 0 lets it wait indefinitely for a worker. A call still running at the deadline returns `status: "running"` with a `job_id` and continues until its own timeout. Encoding and sending large results may delay delivery of the reply.

To stop execution, the server cancels Ghidra’s task monitor, raises an exception at the next line of code, then interrupts the Java thread. Code that still does not stop (a native call that ignores all three) is reported as `still_running`, and the program answers `busy` until it returns.

## Programs and saving

In headless mode, `open_program` imports into the project folder `/` and analyses writable programs unless `analyze` is false. A read-only program, including a version that has yet to be checked out, opens with `analysis="skipped"` and a hint if it still needs analysis. Asking explicitly for analysis on that program with `analyze=true` or `db.analyze()` returns `READ_ONLY`. Programs are saved after analysis on open, when closed and when the server stops unless `--no-autosave` is given. `--read-only` refuses changes made through `db`, including explicit calls to `db.analyze()`. The server can still import and analyse as part of `open_program`.

<a id="security"></a>

## Security

- `execute` runs arbitrary Python in the server process, with the server's files and network. It cannot be turned off. Run the server where that is acceptable: the Docker image, a VM, or your own account for your own samples.
- `--read-only` and `--import-root` prevent mistakes. They do not contain code that sets out to get around them.
- Keep HTTP on loopback. To expose it, bind a specific address, add TLS in front and require a bearer token.
- Secrets (`--ghidra-server-password-env`, `--bsim-password-env`, `--auth-token-env`) are read once at start-up and removed from the environment before Ghidra starts, so `os.environ` in executed code does not show them. They still live in the process; code that goes looking through the JVM can find them. Use accounts with the least privilege that works.
- A malicious binary is data here, as in Ghidra. The server never executes the program under analysis.
