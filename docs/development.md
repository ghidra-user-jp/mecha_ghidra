[English](development.md) | [日本語](development.ja.md) · [README](../README.md)

# Development

## Layout

```
src/mecha_ghidra/
  cli.py config.py errors.py
  server/   the MCP surface: six tools, result shaping, transports (the only package that imports the MCP SDK)
  runtime/  JVM start-up, the Backend seam, headless backend, per-program sessions, executor, jobs
  api/      the db API that model-written code uses (importable without a JVM)
  docs/     the API digest, the search index, recipes/
  gui/      the GUI backend: launch, Swing boundary, runtime, registry, stdio relay
tests/      unit/ wire/ runtime/ gui/ docker/ conformance/
```

`runtime/backend.py` is the seam between the executor and whatever owns the programs. `api/` sees only a session object, never a backend type.

## Checks

```bash
uv sync --extra dev
uv run ruff check src tests && uv run ruff format --check src tests
uv run pytest -q                      # unit and wire tests; no Ghidra needed
```

| Tests | Enabled by | Needs |
| --- | --- | --- |
| `tests/unit`, `tests/wire` | always | nothing (a fake backend; the SDK's client over memory streams and a real HTTP listener) |
| `tests/runtime` | `GHIDRA_RUNTIME_VALIDATION=1` | `GHIDRA_INSTALL_DIR`, JDK 25, the native decompiler |
| `tests/gui` | `GHIDRA_GUI_VALIDATION=1` | the above and a display; a Ghidra window opens |
| `tests/docker` | `MECHA_GHIDRA_DOCKER_IMAGE=<tag>` | Docker and a built image |
| `tests/conformance` (official suite) | `MCP_CONFORMANCE_VALIDATION=1` | Node (`npx`) |

The runtime tests import Ghidra's own exercise program (`tests/fixtures/ghidra/WinHelloCPP.exe`) into a throwaway project. They cover every `db` method, the write model, every recipe, and the server end to end over stdio and HTTP.

Say which of these you ran when you report a change: "tests pass" without Ghidra is not "verified on Ghidra".

## Changing the API

- A public method of `Database`, `Functions`, `Function` or `Types` needs a docstring whose first sentence can stand alone: it is the search summary. Its signature appears in the digest automatically; add a line to `NOTES` in `docs/digest.py` only when the signature is not enough.
- The digest is part of the `execute` tool description. `tests/unit/test_docs.py` holds its size budget, and `tests/wire/test_server.py` holds the budget of the whole `tools/list`. Raising either needs a reason.
- Java classes are imported inside functions so that `api/` imports without a JVM: the tool list is built before Ghidra starts.
- A recipe is a file in `docs/recipes/`: a docstring (title, notes, an optional `Requires: write, gui, shared, bsim` line) followed by code that ends in an expression. The runtime tests execute every recipe that needs no optional feature.
- Rules that came from debugging (JVM flags, how programs are opened, transaction handling, GUI threading) are written as comments where they apply. Keep the reason when you move the code.

## MCP conformance

`tests/conformance/run.py` starts the real server class with the suite's fixture tools added and runs the pinned official suite for both protocol revisions. `expected-failures-<revision>.yml` lists the scenarios for features this server does not implement on purpose (sampling, roots, logging, old-style elicitation, resource subscriptions), each with its reason. The run fails on any other failure and on a listed scenario that starts to pass.

<a id="native-builds"></a>

## Native decompiler builds

| Platform | Command |
| --- | --- |
| Linux ARM64 | `./scripts/build_linux_arm64_decompiler.sh` |
| Apple Silicon macOS | `./scripts/build_decompiler_natives.sh --platform mac_arm_64` |
| Intel macOS | `./scripts/build_decompiler_natives.sh --platform mac_x86_64` |

Each build writes an overlay archive, a patched Ghidra ZIP and their `.sha256` files to `dist/`. The [release workflow](../.github/workflows/release-decompiler-natives.yml) builds them on native hosted runners.

## Releases

1. Run the checks above, including the real-Ghidra tests that the change touches.
2. Before tagging, run `release-decompiler-natives` by hand and verify its artifact.
3. Record the run in [ghidra_release.env](../scripts/ghidra_release.env); if the native files changed, update the pinned hashes there and in the [Dockerfile](../Dockerfile).
4. Tag. The tag build reuses the verified native ZIP and rebuilds the Python package.
5. Check the release assets (the two ZIPs and the source distribution). Publishing to PyPI is not part of a release.

## Documentation

Update English and Japanese together and keep the anchors other pages link to. The README says what the project is and where to go next; procedures live in the guides; exact arguments live in the tool schemas and `mecha_ghidra --help`.
