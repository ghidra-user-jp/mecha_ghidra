[English](bsim.md) | [日本語](bsim.ja.md) · [README](../README.md)

# BSim

With a BSim database configured, the AI can ask which functions in already-registered binaries resemble the ones in front of it: known library code, earlier variants of a sample, code it has seen analysed before.

There is no switch and no extra tool. Start the server with `--bsim-url` and `db.bsim` exists and is listed in the API summary and in `search`; otherwise it is not mentioned.

## Setup

```bash
export BSIM_PASSWORD='...'
uv run mecha_ghidra --bsim-url postgresql://bsim-reader@db.example:5432/malware --bsim-password-env BSIM_PASSWORD
uv run mecha_ghidra --bsim-url file:/data/bsim/corpus          # a local H2 database needs no password
```

Supported schemes are the ones Ghidra supports: `postgresql://`, `file:` (H2), `elastic://` and `https://`. The password is read once and removed from the environment before Ghidra starts. It never appears in a result: `list_programs` and `db.bsim.url` show the URL without it, also when it was typed into `--bsim-url`.

Creating and administering a database is done with Ghidra's own `bsim` tool (`support/bsim`); see Ghidra's BSim documentation.

## Use

```python
db.bsim.status()     # reachable, database, description, executables, signature settings
db.bsim.query("FUN_00401040", similarity=0.7, max_matches=5)
db.bsim.query([f for f in db.functions if f.size >= 64][:200])
```

`query` returns, for each function asked about, its matches with the executable's name, the function, its address, similarity, confidence, architecture and, when the database has one, the executable's URL. Matches from the open program itself (if it is registered) are marked `same_program`. One call takes at most 2,000 functions and 500 matches per function; without `refs` it asks about every function of the program.

Two recipes cover the usual tasks: `recipe:bsim_similar` (find similar functions) and `recipe:bsim_register` (add the open program's signatures to the database, through Ghidra's BSim API).

## Security notes

- Give the AI a database account that can do what it should: read-only for lookups, write access only if it should register programs.
- When a Ghidra Server login is configured as well, a rejected BSim login would make Ghidra retry with the Ghidra Server password. The server blocks that retry, so one password is never offered to the other service.

## Verified

Against a real H2 database: creating it, registering the exercise program with the recipe, `status`, queries for one function, a list and all functions, a missing database, and a cancelled query. The PostgreSQL login path was exercised with Ghidra's real client against a stand-in server that records what is sent. Not verified: queries against a real PostgreSQL database, and Elasticsearch.
