"""Build the Ghidra project the GUI tests share, headlessly, and seed a throwaway settings directory.

Usage: python -m tests.gui.build_project <project_dir> <work_dir>

Run with ``JAVA_TOOL_OPTIONS`` pointing Ghidra's settings, cache and temporary
directories into the test's own tree (``tests.gui.support.ghidra_environment``),
so the user's Ghidra is never touched.

The project ``GUI`` holds Ghidra's exercise PE three times (with a few bytes
appended to tell the copies apart): ``/WinHelloCPP.exe`` and ``/Second.exe``
analysed, ``/Unanalyzed.exe`` as imported (Ghidra asks to analyse it when it
becomes a tool's current program).  The settings get the user agreement only,
so the GUI starts without first-run dialogs.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "ghidra" / "WinHelloCPP.exe"
PROGRAMS = (("WinHelloCPP.exe", True), ("Second.exe", True), ("Unanalyzed.exe", False))


def main(project_dir: Path, work_dir: Path) -> None:
    from mecha_ghidra.config import Settings
    from mecha_ghidra.runtime import jvm
    from mecha_ghidra.runtime.backend import OpenSpec
    from mecha_ghidra.runtime.headless import HeadlessBackend

    sources = work_dir / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    backend = HeadlessBackend(Settings(project_location=project_dir, project_name="GUI"))
    backend.start()
    jvm.attach_current_thread("build-project")
    monitor = jvm.new_monitor(1800)
    try:
        for index, (name, analyze) in enumerate(PROGRAMS):
            source = sources / name
            shutil.copy(FIXTURE, source)
            if index:
                with source.open("ab") as handle:  # other bytes: the same file is never imported twice
                    handle.write(b"\0" * 16 + name.encode())
            handle = backend.open_program(OpenSpec(path=str(source)), monitor, lambda _phase: None)
            if analyze:
                backend.analyze(handle, monitor)
            backend.save(handle, monitor)
            backend.close(handle, save=False)
            sys.stdout.write(f"PROGRAM={handle.key} analysed={analyze}\n")
    finally:
        from ghidra.framework import Application

        settings = Path(str(Application.getUserSettingsDirectory()))
        backend.shutdown()
    settings.mkdir(parents=True, exist_ok=True)
    with (settings / "preferences").open("a", encoding="utf-8") as handle:
        handle.write("GhidraShowWhatsNew=false\nSHOW_TIPS=false\nUSER_AGREEMENT=ACCEPT\n")
    sys.stdout.write(f"SETTINGS={settings}\nPROJECT={project_dir / 'GUI.gpr'}\n")


if __name__ == "__main__":
    import os

    main(Path(sys.argv[1]), Path(sys.argv[2]))
    sys.stdout.flush()
    os._exit(0)  # no interpreter shutdown: nothing is left to close, and JPype's exit handler can wait on the JVM
