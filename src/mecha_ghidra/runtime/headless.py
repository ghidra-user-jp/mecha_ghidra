"""Headless backend: one Ghidra project owned by this process.

Rules carried over from v1:

* programs are opened through their ``DomainFile`` and released with the same
  consumer — ``GhidraProject.openProgram`` keeps a permanent "Batch Processing"
  transaction open, which breaks undo, ``isChanged`` and saving;
* an import is load, save, close, then reopen through the ``DomainFile``;
* a cancelled analysis returns normally from Ghidra, so the monitor is checked
  before the program is marked analysed (``pyghidra.analyze`` marks it anyway);
* the "Analyzed" option is read only if it exists: reading a missing option
  registers it, which is a write.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, TypeVar

from mecha_ghidra.api.functions import count_functions
from mecha_ghidra.api.refs import to_address
from mecha_ghidra.config import Settings
from mecha_ghidra.errors import (
    OPEN_TRANSACTION,
    PROGRAM_NOT_FOUND,
    READ_ONLY,
    STARTUP_FAILED,
    ExecutionInterrupted,
    MechaError,
)
from mecha_ghidra.runtime import jvm
from mecha_ghidra.runtime.backend import (
    GZF_SHA256,
    TRANSACTION_PREFIX,
    CancelProbe,
    Capabilities,
    ImportSource,
    LocatedProgram,
    OpenSpec,
    OpenTarget,
    ProgramHandle,
    RawLayout,
    TransactionOutcome,
    monitor_check,
    undo_steps,
)
from mecha_ghidra.runtime.paths import file_sha256, resolve_import_path
from mecha_ghidra.runtime.project import PROGRAM_CONTENT_TYPE, ProjectLookup, list_project_files, shared_state
from mecha_ghidra.runtime.serialize import format_address

T = TypeVar("T")
logger = logging.getLogger(__name__)

# Keys DefaultProjectManager rewrites whenever a project is opened.
_PROJECT_PREFERENCES = ("LastOpenedProject", "RecentProjects", "ViewedProjects", "ServerInfo")
MAX_CARD_ENTRY_POINTS = 8
RAW_BASE = "Mecha Raw Image Base"
RAW_ENTRY = "Mecha Raw Entry Point"
GZF_LAYOUT = "Mecha GZF Layout"
GZF_SPARSE_START = "Mecha GZF First Block"


# --------------------------------------------------------------------------- program helpers (shared with the GUI backend)


def program_is_analyzed(program: Any) -> bool:
    options = program.getOptions("Program Information")
    return bool(options.contains("Analyzed") and options.getBoolean("Analyzed", False))


def open_domain_program(domain_file: Any, consumer: Any, monitor: Any) -> tuple[Any, int | None]:
    """Open a writable program or a read-only copy pinned to a known repository version."""
    if domain_file.isVersioned() and not domain_file.isCheckedOut():
        # getDomainObject opens DEFAULT_VERSION. Reading the latest version afterwards
        # could label that copy with a check-in that arrived while it was opening.
        version = int(domain_file.getLatestVersion())
        if version <= 0:
            raise MechaError("VERSION_UNAVAILABLE", "The repository did not supply a version to open.")
        return domain_file.getReadOnlyDomainObject(consumer, version, monitor), version
    return domain_file.getDomainObject(consumer, True, False, monitor), None


def _current_entry(program: Any) -> Any:
    options = program.getOptions(program.PROGRAM_INFO)
    if options.contains(RAW_ENTRY):
        try:
            layout = RawLayout(
                int(str(options.getString(RAW_BASE, "0")), 16), int(str(options.getString(RAW_ENTRY, "")), 16)
            )
            return layout.current_entry(program)
        except (ValueError, OverflowError):
            logger.debug("Ignoring invalid raw layout metadata for %s", program.getName())
    return None


def describe_program(handle: ProgramHandle, *, summary: bool = False) -> dict[str, Any]:
    program = handle.program
    card: dict[str, Any] = {
        "format": str(program.getExecutableFormat()),
        "language": str(program.getLanguageID()),
        "function_count": count_functions(program),
        "analyzed": program_is_analyzed(program),
        "unsaved": bool(program.isChanged()),
    }
    shared = shared_state(handle.domain_file, view_version=handle.view_version)
    if shared is not None:
        card["shared"] = shared
    if summary:
        return card
    card.update(
        compiler=str(program.getCompilerSpec().getCompilerSpecID()),
        image_base=format_address(program.getImageBase()),
        address_range=[format_address(program.getMinAddress()), format_address(program.getMaxAddress())],
    )
    sha256 = program.getExecutableSHA256()
    if sha256 is not None:
        card["sha256"] = str(sha256)
    functions = program.getFunctionManager()
    entries = []
    for address in program.getSymbolTable().getExternalEntryPointIterator():
        function = functions.getFunctionAt(address)
        if function is not None:
            entries.append(f"{function.getName()}@{format_address(address)}")
        if len(entries) >= MAX_CARD_ENTRY_POINTS:
            break
    if entries:
        card["entry_points"] = entries
    address = _current_entry(program)
    if address is not None:
        card["entry_point"] = format_address(address)
    return card


def open_transaction_info(program: Any) -> dict[str, Any] | None:
    info = program.getCurrentTransactionInfo()
    if info is None:
        return None
    return {
        "description": str(info.getDescription()),
        "id": int(info.getID()),
        "open_subtransactions": [str(name) for name in info.getOpenSubTransactions()],
    }


def _discard_preceding_entries(program: Any, entry: int, remaining: int) -> None:
    while remaining:
        # Transaction IDs are signed Java ints and can wrap.
        entry = entry - 1 if entry != -(1 << 31) else (1 << 31) - 1
        try:
            program.endTransaction(entry, False)
        except Exception as exc:
            from java.lang import IllegalStateException

            # Already-ended children leave holes in the entry list. Any other
            # error (including reaching its beginning) must stop recovery.
            if not isinstance(exc, IllegalStateException) or not str(exc.getMessage()).startswith(
                "Attempted to end Transaction more than once:"
            ):
                raise
        else:
            remaining -= 1


def rollback_open_transaction(program: Any) -> list[str]:
    """End every open entry of the current transaction without committing.

    Ghidra's TransactionInfo.getID() identifies the database transaction, not
    an entry. DomainObjectDBTransaction assigns consecutive entry IDs from a
    JVM-wide base. Hold one new entry open while walking its predecessors so
    that the transaction cannot finish and be replaced during recovery.
    """
    info = program.getCurrentTransactionInfo()
    if info is None:
        return []
    if program.getSynchronizedDomainObjects() is not None:
        raise MechaError(OPEN_TRANSACTION, "Cannot discard a transaction shared by multiple domain objects.")
    names = [str(name) for name in info.getOpenSubTransactions()]
    try:
        anchor = program.startTransaction("Recover open transaction")
        same_transaction = False
        try:
            same_transaction = program.getCurrentTransactionInfo() == info
            if same_transaction:
                _discard_preceding_entries(program, int(anchor), len(names))
        finally:
            # If the original transaction has gone away, do not abort its replacement.
            program.endTransaction(anchor, not same_transaction)
    except Exception as exc:
        raise MechaError(OPEN_TRANSACTION, f"Could not discard the open transaction ({exc}).") from exc
    if not same_transaction or program.getCurrentTransactionInfo() is not None or str(info.getStatus()) != "ABORTED":
        raise MechaError(OPEN_TRANSACTION, "Could not confirm that the original transaction was rolled back.")
    return names


def undo_marker(program: Any) -> tuple[int, str]:
    return int(program.getAllUndoNames().size()), str(program.getUndoName())


def run_transaction(program: Any, description: str, fn: Callable[[], T]) -> tuple[T, TransactionOutcome]:
    """Explicit start/end: ``program.withTransaction`` commits even when the callback throws."""
    transaction = program.startTransaction(description)
    succeeded = False
    try:
        info = program.getCurrentTransactionInfo()
        result = fn()
        succeeded = True
    finally:
        program.endTransaction(transaction, succeeded)
    status = str(info.getStatus()) if info is not None else "UNKNOWN"
    if status != "COMMITTED":
        raise MechaError(
            "TRANSACTION_NOT_COMMITTED",
            f"The transaction {description!r} did not commit (status {status}).",
            hint="Check for an aborted or unclosed nested transaction and verify the program before retrying.",
            details={"transaction": description, "status": status},
        )
    return result, TransactionOutcome(committed=True, changed=bool(info.hasCommittedDBTransaction()))


def undo_mecha_steps(
    program: Any, steps: int, *, cancel: CancelProbe | None = None, completed: list[str] | None = None
) -> list[str]:
    """Undo up to ``steps`` steps, refusing anything this server did not name."""
    if program.getCurrentTransactionInfo() is not None:
        raise MechaError(
            OPEN_TRANSACTION,
            "cannot undo while a transaction is open",
            hint="End the open transaction first (see open_transaction in the last result).",
        )

    def refusal(name: str) -> MechaError:
        return MechaError(
            "UNDO_REFUSED",
            f"the next undo step is {name!r}, which was not made through a db write method",
            hint="db.undo() only undoes 'Mecha: ...' steps. A raw transaction of your own can be undone with program.undo().",
        )

    return undo_steps(program, steps, cancel=cancel, completed=completed, refusal=refusal)


def analyze_program(program: Any, monitor: Any) -> bool:
    """Auto-analysis in one transaction; a cancelled run is rolled back and never marked analysed."""
    from ghidra.app.script import GhidraScriptUtil
    from ghidra.program.flatapi import FlatProgramAPI
    from ghidra.program.util import GhidraProgramUtilities

    def analyze() -> None:
        FlatProgramAPI(program, monitor).analyzeAll(program)
        if monitor.isCancelled():
            timed_out = bool(getattr(monitor, "didTimeout", lambda: False)())
            raise ExecutionInterrupted("timeout" if timed_out else "cancelled")
        GhidraProgramUtilities.markProgramAnalyzed(program)

    # Script-based analyzers (e.g. the Windows resource analyzer) need the OSGi bundle host.
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        _, outcome = run_transaction(program, TRANSACTION_PREFIX + "auto analysis", analyze)
        return outcome.changed
    finally:
        GhidraScriptUtil.releaseBundleHostReference()


@contextlib.contextmanager
def preserved_project_preferences() -> Iterator[None]:
    """Keep the user's Ghidra GUI preferences as they were across a project open or create.

    Ghidra's project manager records every project it opens as the last opened
    and a recent project.  Those entries belong to the user's GUI: without this,
    the next Ghidra they start would try to open this server's project.
    """
    from ghidra.framework.preferences import Preferences

    remembered = {key: Preferences.getProperty(key) for key in _PROJECT_PREFERENCES}
    try:
        yield
    finally:
        try:
            for key, value in remembered.items():
                if value is None:
                    Preferences.removeProperty(key)
                else:
                    Preferences.setProperty(key, value)
            Preferences.store()
        except Exception:
            logger.warning("could not restore the Ghidra project preferences", exc_info=True)


def split_project_location(location: Path, name: str) -> tuple[Path, str]:
    """Accept either a directory plus a name, or the path of a ``.gpr`` file."""
    if location.suffix == ".gpr":
        return location.parent, location.stem
    return location, name


def _archive_layout(spec: OpenSpec) -> str:
    """Match explicit overrides independently of values inherited from the archive."""
    return ",".join(hex(value) if value is not None else "inherit" for value in (spec.image_base, spec.entry_point))


def _configure_layout(program: Any, spec: OpenSpec, *, packed: bool) -> RawLayout:
    """Record the effective placement, including any entry Ghidra moved with the image."""
    if spec.image_base is not None:
        program.setImageBase(to_address(program, spec.image_base), True)
    if spec.entry_point is not None:
        address = to_address(program, spec.entry_point)
        if not program.getMemory().contains(address):
            raise MechaError("IMPORT_FAILED", "entry_point is outside the loaded raw image")
        program.getSymbolTable().addExternalEntryPoint(address)
    else:
        address = _current_entry(program)
    base = int(program.getImageBase().getOffset()) & ((1 << 64) - 1)
    entry = None if address is None else int(address.getOffset()) & ((1 << 64) - 1)
    options = program.getOptions(program.PROGRAM_INFO)
    options.setString(RAW_BASE, hex(base))
    if entry is not None:
        options.setString(RAW_ENTRY, hex(entry))
    elif options.contains(RAW_ENTRY):
        options.removeOption(RAW_ENTRY)
    sparse_start = None
    if packed:
        memory = program.getMemory()
        minimum = memory.getMinAddress()
        if minimum is not None and not memory.contains(program.getImageBase()):
            sparse_start = str(minimum)
            options.setString(GZF_SPARSE_START, sparse_start)
        elif options.contains(GZF_SPARSE_START):
            options.removeOption(GZF_SPARSE_START)
    return RawLayout(base, entry, sparse_start)


class _ImportOptions:
    """Match project metadata once the loader name has been resolved for an open request."""

    def __init__(self, spec: OpenSpec):
        self.spec = spec
        self.has_layout = spec.image_base is not None or spec.entry_point is not None
        loader_format = None
        if spec.loader:
            from ghidra.app.util.opinion import LoaderService

            loader_format = next(
                (
                    str(loader.getName())
                    for loader in LoaderService.getAllLoaders()
                    if str(loader.getClass().getSimpleName()) == spec.loader
                ),
                None,
            )
            if loader_format is None:
                raise MechaError("IMPORT_FAILED", f"unknown loader {spec.loader!r}")
        self.loader_format = loader_format

    def _match(self, target: LocatedProgram, metadata: Any, *, file_import: bool) -> LocatedProgram | None:
        spec = self.spec
        # Restoring a GZF preserves the embedded executable format and layout.
        packed = metadata.get(GZF_SHA256) is not None
        if self.loader_format:
            if packed and spec.loader != "GzfLoader":
                return None
            if not packed and str(metadata.get("Executable Format")) != self.loader_format:
                return None
        if spec.language and str(metadata.get("Language ID")).split(" ", 1)[0] != spec.language:
            return None
        if spec.compiler and str(metadata.get("Compiler ID")) != spec.compiler:
            return None
        if packed and file_import:
            overrides = metadata.get(GZF_LAYOUT)
            if overrides is None:
                # Older copies recorded a raw base for any override. It cannot
                # distinguish inherited values from explicit placement.
                if self.has_layout or metadata.get(RAW_BASE) is not None:
                    return None
            elif overrides != _archive_layout(spec):
                return None
        if not self.has_layout and (packed or not file_import):
            return target
        if str(metadata.get("Executable Format")) != "Raw Binary":
            return None if self.has_layout else target
        recorded_base = metadata.get(RAW_BASE)
        if recorded_base is None:
            # Default BinaryLoader imports can lack recorded layout options.
            minimum = str(metadata.get("Minimum Address")).rsplit(":", 1)[-1].removeprefix("0x")
            if not minimum or minimum.strip("0"):
                return None
        recorded_entry = metadata.get(RAW_ENTRY)
        try:
            base = int(str(recorded_base or "0x0"), 16)
            entry = None if recorded_entry is None else int(str(recorded_entry), 16)
        except ValueError:
            return None
        if (not packed or spec.image_base is not None) and base != (spec.image_base or 0):
            return None
        if (not packed or spec.entry_point is not None) and entry != spec.entry_point:
            return None
        sparse_start = metadata.get(GZF_SPARSE_START) if packed else None
        return replace(target, layout=RawLayout(base, entry, sparse_start))

    def project_path(self, item: Any) -> LocatedProgram:
        spec = self.spec
        target = LocatedProgram.capture(item)
        if not (spec.language or spec.compiler or spec.loader or self.has_layout):
            return target
        matched = self._match(target, item.getMetadata(), file_import=False)
        if matched is None:
            raise MechaError(
                "IMPORT_OPTIONS_MISMATCH",
                f"{item.getPathname()} was imported with different options",
                hint="Pass the original binary's filesystem path to import with these options.",
            )
        return matched

    def match_import(self, candidate: LocatedProgram, metadata: Any) -> LocatedProgram | None:
        return self._match(candidate, metadata, file_import=True)


class HeadlessBackend:
    capabilities = Capabilities(import_files=True, analyze=True, save_on_close=True, gui=False)

    def __init__(self, settings: Settings):
        self.settings = settings
        location = settings.project_location or (Path.home() / ".mecha_ghidra" / "projects")
        self.project_dir, self.project_name = split_project_location(location.expanduser(), settings.project_name)
        self.project: Any = None

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> None:
        jvm.start_headless_jvm(self.settings.ghidra_path, redirect_stdout=True)
        jvm.attach_current_thread("mecha-startup")
        try:
            self._install_authenticator()
            self._open_project()
        finally:
            jvm.detach_current_thread()

    def _install_authenticator(self) -> None:
        shared = self.settings.shared
        if shared is None:
            return
        from ghidra.framework.client import ClientUtil, PasswordClientAuthenticator

        ClientUtil.setClientAuthenticator(PasswordClientAuthenticator(shared.user, shared.password))
        # The authenticator keeps what it needs inside the JVM; do not leave a copy where executed
        # code finds it by walking the settings (it can still dig it out of the JVM: see the docs).
        object.__setattr__(shared, "password", "")

    def _open_project(self) -> None:
        import pyghidra

        self.project_dir.mkdir(parents=True, exist_ok=True)
        try:
            with preserved_project_preferences():
                self.project = pyghidra.open_project(str(self.project_dir), self.project_name, create=True)
        except Exception as exc:
            text = f"{type(exc).__name__}: {getattr(exc, 'getMessage', lambda: None)() or exc}"
            locked = "lock" in text.lower()
            raise MechaError(
                STARTUP_FAILED,
                f"could not open the Ghidra project {self.project_dir / self.project_name}: {text}",
                hint=(
                    "Another process (a Ghidra GUI or a second server) has this project open. Close it, or give "
                    "this server its own project with --project-name / --project-location."
                    if locked
                    else None
                ),
            ) from exc

    def shutdown(self) -> None:
        if self.project is not None:
            try:
                self.project.close()
            except Exception:
                logger.exception("closing the project failed")
            self.project = None

    # ------------------------------------------------------------------ threads and monitors

    def attach_thread(self, name: str) -> Any:
        return jvm.attach_current_thread(name)

    def detach_thread(self) -> None:
        jvm.detach_current_thread()

    def interrupt_thread(self, token: Any) -> None:
        if token is not None:
            token.interrupt()

    def clear_interrupt(self) -> None:
        jvm.clear_interrupt()

    def new_monitor(self, timeout: float) -> Any:
        return jvm.new_monitor(timeout)

    def flat_api(self, handle: ProgramHandle, monitor: Any) -> Any:
        from ghidra.program.flatapi import FlatProgramAPI

        return FlatProgramAPI(handle.program, monitor)

    # ------------------------------------------------------------------ project

    def _project_data(self) -> Any:
        if self.project is None:
            raise MechaError(STARTUP_FAILED, "the Ghidra project is not open")
        return self.project.getProjectData()

    def project_files(self) -> list[dict[str, Any]]:
        return list_project_files(self._project_data())

    def locate(self, spec: OpenSpec, *, check_cancelled: Callable[[], None] | None = None) -> OpenTarget:
        path = spec.path.strip()
        data = self._project_data()
        options = _ImportOptions(spec)
        lookup = ProjectLookup(data, path, check_cancelled)
        existing = lookup.by_path()
        if existing is not None:
            return options.project_path(existing)
        if not lookup.local.exists():
            named = lookup.by_name()
            if len(named) == 1:
                return options.project_path(named[0])
        source = resolve_import_path(path, self.settings.import_roots)
        digest = file_sha256(source, check_cancelled=check_cancelled)
        packed = spec.loader == "GzfLoader"
        if spec.loader is None and source.suffix.lower() == ".gzf":
            from ghidra.framework.store.local import ItemSerializer
            from java.io import File

            # Match GzfLoader's detection even when a compiler hint would
            # otherwise make Ghidra treat the archive itself as a raw image.
            packed = bool(ItemSerializer.isPackedFile(File(str(source))))
            if packed:
                options = _ImportOptions(replace(spec, loader="GzfLoader"))
        return lookup.by_digest(digest, refine=options.match_import) or ImportSource(source, digest, packed)

    def _other_architectures(self, path: Path, chosen: str) -> list[str]:
        """Preferred load specs the loader did not pick (the other slices of a universal binary)."""
        from ghidra.app.util.bin import FileByteProvider
        from ghidra.app.util.opinion import LoaderService
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File
        from java.nio.file import AccessMode

        java_file = File(str(path))
        provider = FileByteProvider(java_file, FileSystemService.getInstance().getLocalFSRL(java_file), AccessMode.READ)
        try:
            others: list[str] = []
            specs = LoaderService.getAllSupportedLoadSpecs(provider)
            for loader in specs.keySet():
                for spec in specs.get(loader):
                    pair = spec.getLanguageCompilerSpec()
                    if spec.isPreferred() and pair is not None:
                        text = f"{pair.languageID}:{pair.compilerSpecID}"
                        if not text.startswith(chosen) and text not in others:
                            others.append(text)
                break  # only the best loader's specs
            return others
        finally:
            provider.close()

    def _import(self, source: ImportSource, spec: OpenSpec, monitor: Any) -> tuple[Any, LocatedProgram]:
        import pyghidra

        path = source.path
        builder = (
            pyghidra.program_loader().project(self.project).projectFolderPath("/").source(str(path)).monitor(monitor)
        )
        packed = source.packed
        if packed:
            builder = builder.loaders("GzfLoader")
        else:
            if spec.loader:
                builder = builder.loaders(spec.loader)
            if spec.language:
                builder = builder.language(spec.language)
            if spec.compiler:
                builder = builder.compiler(spec.compiler)
        try:
            results = builder.load()
        except Exception as exc:
            raise MechaError(
                "IMPORT_FAILED",
                f"Ghidra could not load {path.name}: {getattr(exc, 'getMessage', lambda: None)() or exc}",
                hint="For a raw image pass loader='BinaryLoader' and language='<processor>:<endian>:<size>:<variant>' (search('language id') lists the form).",
            ) from exc
        try:
            loaded = results.getPrimary()
            if loaded is None:
                raise MechaError("IMPORT_FAILED", f"Ghidra produced no program for {path.name}")
            # GZF restores an existing database, including the *original*
            # executable's digest. Verify the archive and executable separately.
            program = loaded.getDomainObject()
            digest = program.getExecutableSHA256()
            executable_sha256 = str(digest) if digest is not None else None
            # Some loaders set the digest before copying the bytes. Check the
            # source again after load and before saving anything to the project.
            try:
                current_sha256 = file_sha256(path, check_cancelled=monitor_check(monitor))
            except OSError:
                current_sha256 = None
            if current_sha256 != source.sha256 or (not packed and executable_sha256 != source.sha256):
                raise MechaError(
                    "PROGRAM_CHANGED",
                    f"Could not verify {path.name} against the file matched during lookup.",
                    hint="Wait for the file to finish updating, then retry open_program.",
                )
            # Restoring a database can silently ignore loader hints. Reject
            # the mismatch before loaded.save() creates a project file.
            if (spec.language and str(program.getLanguageID()) != spec.language) or (
                spec.compiler and str(program.getCompilerSpec().getCompilerSpecID()) != spec.compiler
            ):
                raise MechaError(
                    "IMPORT_OPTIONS_MISMATCH",
                    f"{path.name} loaded as {program.getLanguageID()} with compiler "
                    f"{program.getCompilerSpec().getCompilerSpecID()}, contrary to the requested import options.",
                    hint="Check the requested language and compiler. A GZF preserves its original program settings.",
                )
            layout = None
            configure_layout = spec.image_base is not None or spec.entry_point is not None
            if packed or configure_layout:
                if configure_layout and str(program.getExecutableFormat()) != "Raw Binary":
                    raise MechaError("IMPORT_FAILED", "image_base and entry_point require the raw BinaryLoader")
                tx = program.startTransaction("Configure import")
                commit = False
                try:
                    options = program.getOptions(program.PROGRAM_INFO)
                    if packed:
                        options.setString(GZF_SHA256, source.sha256)
                        options.setString(GZF_LAYOUT, _archive_layout(spec))
                    if configure_layout:
                        layout = _configure_layout(program, spec, packed=packed)
                        if not layout.matches(program):
                            raise MechaError("IMPORT_OPTIONS_MISMATCH", "Cannot verify the loaded raw image layout.")
                    commit = True
                finally:
                    program.endTransaction(tx, commit)
            domain_file = loaded.save(monitor)
            target = LocatedProgram.capture(domain_file, sha256=executable_sha256)
            if layout is not None:
                target = replace(target, layout=layout)
            if packed:
                target = replace(target, archive_sha256=source.sha256)
            return domain_file, target
        finally:
            results.close()

    def open_program(self, spec: OpenSpec, monitor: Any, phase: Callable[[str], None]) -> ProgramHandle:
        target = self.locate(spec, check_cancelled=monitor_check(monitor))
        return self.open_located(spec, target, monitor, phase)

    def open_located(
        self, spec: OpenSpec, target: OpenTarget, monitor: Any, phase: Callable[[str], None]
    ) -> ProgramHandle:
        from java.lang import Object

        source_path = None
        if isinstance(target, ImportSource):
            phase("importing")
            source_path = target.path
            domain_file, target = self._import(target, spec, monitor)
        else:
            domain_file = self._project_data().getFile(target.key)
            if domain_file is None:
                raise MechaError(PROGRAM_NOT_FOUND, f"{target.key} is no longer in the project")
            target.require_file(domain_file)
        if str(domain_file.getContentType()) != PROGRAM_CONTENT_TYPE:
            raise MechaError(
                PROGRAM_NOT_FOUND, f"{domain_file.getPathname()} is a {domain_file.getContentType()}, not a program"
            )
        phase("opening")
        consumer = Object()
        program, view_version = open_domain_program(domain_file, consumer, monitor)
        try:
            handle = ProgramHandle(
                key=target.key,
                name=str(domain_file.getName()),
                program=program,
                consumer=consumer,
                domain_file=domain_file,
                imported=source_path is not None,
            )
            handle.view_version = view_version
            handle.pin_domain_file()
            target.require_identity(domain_file)
            target.require_identity(program.getDomainFile())
            target.require_program(program)
            if source_path is not None:
                try:
                    others = self._other_architectures(source_path, str(program.getLanguageID()))
                except Exception:
                    others = []
                if others:
                    handle.notes["other_architectures"] = others
                    handle.notes["architecture_note"] = (
                        f"The file holds several architectures; {program.getLanguageID()} was loaded. "
                        "Pass language=<id> to open_program for another one."
                    )
            handle.require_domain_file()
            return handle
        except BaseException:
            program.release(consumer)
            raise

    def is_open(self, handle: ProgramHandle) -> bool:
        return not handle.program.isClosed() and handle.matches_domain_file()

    def analyze(self, handle: ProgramHandle, monitor: Any, *, force: bool = False) -> bool:
        handle.require_domain_file()
        if program_is_analyzed(handle.program) and not force:
            return False
        if handle.view_version is not None or not handle.program.canSave():
            raise MechaError(
                READ_ONLY,
                f"Analysis skipped because {handle.name} cannot be saved.",
                hint=(
                    "Check out the file before analysis. In a shared project use db.shared.checkout(), then db.analyze()."
                    if handle.view_version is not None
                    else "Open a writable copy to run analysis."
                ),
            )
        return analyze_program(handle.program, monitor or jvm.new_monitor(self.settings.max_timeout))

    def save(self, handle: ProgramHandle, monitor: Any) -> None:
        from ghidra.util.task import TaskMonitor

        handle.require_domain_file()
        program = handle.program
        if not program.isChanged():
            return
        if not program.canSave():
            raise MechaError(
                "SAVE_REFUSED",
                f"{handle.name} cannot be saved (read-only, or a versioned file that is not checked out)",
                hint="For a shared project check the file out first: db.shared.checkout().",
            )
        if program.getCurrentTransactionInfo() is not None:
            raise MechaError(
                OPEN_TRANSACTION, "cannot save while a transaction is open", hint="End the open transaction first."
            )
        program.save("Mecha Ghidra", monitor or TaskMonitor.DUMMY)
        if program.isChanged():
            raise MechaError("SAVE_FAILED", f"{handle.name} still has unsaved changes after saving")

    def close(self, handle: ProgramHandle, *, save: bool) -> None:
        program = handle.program
        if not program.isClosed() and program.isUsedBy(handle.consumer):
            if save:
                self.save(handle, None)
            program.release(handle.consumer)

    def unsaved(self, handle: ProgramHandle) -> bool:
        return bool(handle.program.isChanged())

    def describe(self, handle: ProgramHandle, *, summary: bool = False) -> dict[str, Any]:
        return describe_program(handle, summary=summary)

    def status(self) -> dict[str, Any]:
        status: dict[str, Any] = {
            "backend": "headless",
            "project": str(self.project_dir / self.project_name),
        }
        if self.settings.read_only:
            status["read_only"] = True
        status["shared_project"] = self.shared_status()
        if self.settings.bsim is not None:
            from mecha_ghidra.api.bsim import public_url

            # Never the configured URL as typed: it may carry a password.
            status["bsim"] = {"configured": True, "url": public_url(self.settings.bsim.url)}
        else:
            status["bsim"] = {"configured": False}
        return status

    def extras(self, session: Any) -> dict[str, Any]:
        extras: dict[str, Any] = {}
        if self.settings.shared is not None or (self.project is not None and self.project.getRepository() is not None):
            from mecha_ghidra.api.shared import Shared

            extras["shared"] = Shared(session)
        if self.settings.bsim is not None:
            from mecha_ghidra.api.bsim import Bsim

            extras["bsim"] = Bsim(session, self.settings.bsim)
        return extras

    def shared_status(self) -> dict[str, Any]:
        configured = self.settings.shared is not None
        status: dict[str, Any] = {"configured": configured}
        repository = None if self.project is None else self.project.getRepository()
        if repository is None:
            if configured:
                status["connected"] = False
                status["note"] = "credentials are configured but this project is not a shared (Ghidra Server) project"
            return status
        info = repository.getServerInfo()
        status.update(
            connected=bool(repository.isConnected()),
            server=f"{info.getServerName()}:{info.getPortNumber()}" if info is not None else None,
            repository=str(repository.getName()),
        )
        if configured:
            status["user"] = self.settings.shared.user
        return status

    # ------------------------------------------------------------------ writes

    def transact(self, handle: ProgramHandle, description: str, fn: Callable[[], T]) -> tuple[T, TransactionOutcome]:
        handle.require_domain_file()
        return run_transaction(handle.program, description, fn)

    def open_transaction(self, handle: ProgramHandle) -> dict[str, Any] | None:
        return open_transaction_info(handle.program)

    def rollback_open_transaction(self, handle: ProgramHandle) -> list[str]:
        return rollback_open_transaction(handle.program)

    def undo(
        self,
        handle: ProgramHandle,
        steps: int,
        *,
        cancel: CancelProbe | None = None,
        completed: list[str] | None = None,
    ) -> list[str]:
        handle.require_domain_file()
        return undo_mecha_steps(handle.program, steps, cancel=cancel, completed=completed)

    def undo_marker(self, handle: ProgramHandle) -> Any:
        return undo_marker(handle.program)


__all__ = [
    "HeadlessBackend",
    "analyze_program",
    "describe_program",
    "open_domain_program",
    "open_transaction_info",
    "preserved_project_preferences",
    "program_is_analyzed",
    "rollback_open_transaction",
    "run_transaction",
    "shared_state",
    "split_project_location",
    "undo_marker",
    "undo_mecha_steps",
]
