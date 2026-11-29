# Mecha Ghidra

A Code Mode MCP server for Ghidra. Instead of one tool per operation, it gives an AI agent six tools; the main one, `execute`, runs Python against a small typed API (`db`) inside Ghidra, so one call can decompile, filter, follow references and annotate.

[English](README.md) | [日本語](README.ja.md) · [Getting started](docs/usage.md) · [Configuration](docs/configuration.md) · [Migrating from v1](docs/migration-v2.md) · [Releases](https://github.com/ghidra-user-jp/mecha_ghidra/releases)

<img src="https://github.com/user-attachments/assets/0adbf0e3-4ad9-4a7b-87a6-62a2f9921bb7" alt="Mecha Ghidra" width="480" />

## Why Code Mode

An experiment with the same model on the same reverse-engineering questions compared v1 (one tool per operation) with a Code Mode server for another disassembler. Accuracy was equal; the per-operation design needed a median of 46.5 tool calls and 5.1 minutes per question, against 17 calls and 2.4 minutes. The cost came from one decompilation per call, from paging through truncated results and from bookkeeping calls, not from the analysis engine.

v2 removes those causes:

- **Six tools, about 18,000 characters of tool definitions** (v1.1.0: 58 tools and about 117,000 characters by default).
- **One call does many steps.** `execute` loops, filters and returns only what is needed; variables persist between calls.
- **The API is in the tool description.** A generated summary of `db` (about 1,500 tokens) is part of `execute`, so the model does not have to guess names or search first.
- **Errors say how to fix them.** A wrong attribute gets "Did you mean: .address?"; a write outside a transaction is pointed at `db.write`.
- **Results always serialize and are bounded.** Large results are cut along their structure; the full value stays in `_` for the next call.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture.dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture.svg">
  <img src="docs/assets/architecture.svg" alt="In headless mode, an MCP client uses Mecha Ghidra to analyze a local Ghidra project. BSim provides function matching, and Ghidra Server supports shared projects.">
</picture>

## The tools

| Tool | Purpose |
| --- | --- |
| `execute` | Run Python against the open program: analysis and edits |
| `search` | Look up the `db` API, recipes and the whole Ghidra API |
| `open_program` | Import (and auto-analyse) a file, or open a program of the project |
| `list_programs` | Open programs, project files, running jobs, Ghidra Server and BSim state |
| `close_program` | Close a program |
| `job` | Wait for or cancel a call that answered `running` |

```python
# one execute call: who uses the strings that mention "password", with the code of those functions
hits = db.strings("password", xrefs=True)
users = {x.function for s in hits for x in s.xrefs if x.function}
{"strings": [(s.value, hex(s.address)) for s in hits], "code": db.decompile(sorted(users))}
```

## Getting started

| Environment | Start here |
| --- | --- |
| Ghidra installed locally | [Local setup and first analysis](docs/usage.md#local-setup) |
| A container with Ghidra inside | [Docker guide](docs/docker.md) |
| Work in a Ghidra window the user watches | [GUI live sharing](docs/gui-live.md) |

Local use needs Python 3.10 or later, [uv](https://docs.astral.sh/uv/getting-started/installation/), Ghidra 12.2 with the native decompiler for your platform, and JDK 25. See [Requirements](docs/usage.md#requirements).

```bash
git clone https://github.com/ghidra-user-jp/mecha_ghidra.git
cd mecha_ghidra
uv sync
export GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra_12.2_PUBLIC

uv run mecha_ghidra doctor          # checks Ghidra, the JDK and the native decompiler
uv run mecha_ghidra --transport stdio
```

Register that command with your MCP client ([examples](docs/usage.md#clients)). Then `open_program` with the path of a binary imports and analyses it, and `execute` works on it.

## Security

`execute` runs arbitrary Python inside the server process and is always enabled: that is what Code Mode is. The security boundary is the process or container, not the server. HTTP accepts only loopback Host and Origin values by default; the Docker image runs as a non-root user. `--read-only` and `--import-root` are guard rails against mistakes, not sandboxes. See [Security](docs/configuration.md#security).

## Documentation

- [Getting started](docs/usage.md): requirements, clients, first analysis, how `execute` behaves
- [Configuration](docs/configuration.md): options, transports, limits, security
- [GUI live sharing](docs/gui-live.md): run inside a Ghidra GUI
- [Shared projects](docs/shared-projects.md) and [BSim](docs/bsim.md)
- [Docker](docs/docker.md)
- [Migrating from v1](docs/migration-v2.md)
- [Development](docs/development.md): tests, conformance, native decompiler builds, releases
- [Design record (Japanese)](docs/code-mode-design.ja.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
