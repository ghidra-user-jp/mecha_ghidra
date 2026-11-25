"""Fixtures of the real-GUI tests: one analysed project and seeded settings, built headlessly once per run."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import GUI_ENABLED
from tests.gui.support import ROOT, TIME_SCALE


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="session")
def prepared(tmp_path_factory) -> tuple[Path, Path]:
    """``(project directory, settings directory)`` to copy from; the user's Ghidra is never used."""
    if not GUI_ENABLED:
        pytest.skip("GUI tests are opt-in")
    if not os.environ.get("GHIDRA_INSTALL_DIR"):
        pytest.skip("GHIDRA_INSTALL_DIR is not set")
    base = tmp_path_factory.mktemp("gui-prepared")
    project, settings = base / "project", base / "settings"
    environment = {
        **os.environ,
        "JAVA_TOOL_OPTIONS": (
            f"-Dapplication.settingsdir={settings} -Dapplication.cachedir={base / 'ghidra-cache'}"
            f" -Dapplication.tempdir={base / 'ghidra-temp'}"
        ),
    }
    built = subprocess.run(
        [sys.executable, "-m", "tests.gui.build_project", str(project), str(base)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=900 * TIME_SCALE,
    )
    (base / "build.log").write_text(built.stdout + built.stderr)
    assert built.returncode == 0, built.stdout[-4000:] + built.stderr[-4000:]
    assert (project / "GUI.gpr").is_file()
    return project, settings
