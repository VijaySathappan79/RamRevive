"""Tests for the RamRevive Windows .exe builder."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

import build_exe


def test_build_pyinstaller_command_modes() -> None:
    py = Path(r"d:\RamRevive\.venv\Scripts\python.exe")
    cmd_onefile = build_exe.build_pyinstaller_command(py, mode="onefile", clean=True)
    assert "-m" in cmd_onefile and "PyInstaller" in cmd_onefile
    assert "--onefile" in cmd_onefile
    assert "--clean" in cmd_onefile
    assert "--windowed" in cmd_onefile
    assert any("taskbar.ico" in arg for arg in cmd_onefile)
    assert "--exclude-module" in cmd_onefile
    assert "matplotlib" in cmd_onefile
    assert "PySide6.QtPdf" in cmd_onefile

    cmd_onedir = build_exe.build_pyinstaller_command(py, mode="onedir", clean=False)
    assert "--onedir" in cmd_onedir
    assert "--clean" not in cmd_onedir

    with pytest.raises(ValueError):
        build_exe.build_pyinstaller_command(py, mode="invalid")


def test_resolve_python_and_missing_pyinstaller_error() -> None:
    resolved = build_exe.resolve_python_executable()
    assert resolved.exists()

    with patch("build_exe.check_pyinstaller_available", return_value=False):
        with pytest.raises(RuntimeError, match="PyInstaller is not installed"):
            build_exe.build_executable(mode="onefile", clean=False)
        assert build_exe.main(["--mode", "onefile", "--no-clean"]) == 1
