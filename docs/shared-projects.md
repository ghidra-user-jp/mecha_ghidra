[English](shared-projects.md) | [日本語](shared-projects.ja.md) · [README](../README.md)

# Shared projects (Ghidra Server)

With a Ghidra Server behind the project, the AI's names, types and comments reach the people who continue the analysis in the Ghidra GUI: it checks a program out, edits and saves it, and checks it in as a new version.

There is no switch for this and no extra tool. When the server is started with the login below on a shared project, `db.shared` exists and is listed in the API summary and in `search`; otherwise it is not mentioned and `db.shared` says it is not configured.

## Setup

1. Create the shared project once in the Ghidra GUI (File > New Project > Shared Project), or use an existing one. The server opens the local project; the repository connection is part of it.
2. Start the server with the account and the name of an environment variable that holds its password:

   ```bash
   export GHIDRA_SERVER_PASSWORD='...'
   uv run mecha_ghidra --project-location /path/to/team.gpr \
     --ghidra-server-user analyst-bot --ghidra-server-password-env GHIDRA_SERVER_PASSWORD
   ```

The password is read once, removed from the environment before Ghidra starts, and installed as Ghidra's client authenticator; there is no option that takes it on the command line. Use an account for the AI with the least privileges that work, not a personal one: see [Security](configuration.md#security).

A server with a self-signed certificate is rejected by Ghidra 12.2. Pass the trust store through the JVM: `JAVA_TOOL_OPTIONS="-Dghidra.cacerts=/path/to/cacerts"`.

`list_programs` reports the connection (`shared_project`: server, repository, connected) and, for each file, whether it is versioned and checked out.

## Working with versions

```python
db.shared.status()                       # versioned, checked_out, version, latest_version, can_checkout, ...
db.shared.checkout()                     # needed before edits can be saved
db.function("FUN_00401040").rename("create_main_window")
db.save()
db.shared.checkin("name the window setup")   # a new version; keeps the checkout
```

| Method | Effect |
| --- | --- |
| `status()` | Version-control facts of the open program |
| `add(comment)` | Put a private program under version control as version 1 |
| `checkout(exclusive=False)` | Check out; `exclusive=True` keeps others from checking out |
| `checkin(comment, keep_checked_out=True)` | Commit the saved program as a new version |
| `update()` | Bring the program to the latest version on the server |
| `undo_checkout(keep=False)` | Give up the checkout and its changes; `keep=True` leaves them as `<name>.keep` |

Things to know:

- **Save before checking in.** `checkin` refuses unsaved changes and says to call `db.save()`.
- **No merges.** If someone else checked in since your checkout, check-in and update answer `MERGE_REQUIRED`: a person merges in the Ghidra GUI. An exclusive checkout avoids the situation.
- **The program object changes.** `add`, `checkout`, `undo_checkout` and some updates reopen the program. `program`, `currentProgram` and `flat` are rebound; models and raw objects fetched before must be fetched again.
- **A program that is not checked out is a read-only view.** Edits made in it cannot be saved or carried into a checkout.
- **If the server goes away**, calls answer `NOT_CONNECTED`; nothing prompts and nothing hangs.

In the [GUI backend](gui-live.md) version control stays with the person at the GUI and `db.shared` is not offered.

## Verified

On a real Ghidra Server 12.2 on loopback: add, checkout, edit and save, check-in (version and history), update after another client's check-in, the merge-required refusals, exclusive checkouts, undo with and without keeping, and a server stopped mid-run. Not verified: a second client in another process, very large programs, cancelling a version-control operation.
