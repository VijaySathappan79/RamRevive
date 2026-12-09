"""Automated Windows .exe builder for RamRevive using PyInstaller."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent


def resolve_python_executable() -> Path:
    """Prefer the project's .venv Python interpreter when present."""
    venv_python = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    if venv_python.exists():
        return venv_python
    return Path(sys.executable)


def build_pyinstaller_command(python_exe: Path, mode: str = "onefile", clean: bool = True) -> list[str]:
    """Build the PyInstaller CLI argument list for RamRevive."""
    if mode not in ("onefile", "onedir"):
        raise ValueError(f"Unsupported build mode: {mode}")

    cmd = [
        str(python_exe),
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--windowed",
        f"--{mode}",
        "--name",
        "RamRevive",
        "--add-data",
        f"{ROOT_DIR / 'config.json'};.",
        "--add-data",
        f"{ROOT_DIR / 'assets'};assets",
    ]
    icon_path = ROOT_DIR / "assets" / "icon.ico"
    if icon_path.exists():
        cmd.extend(["--icon", str(icon_path)])
    if clean:
        cmd.append("--clean")
    cmd.append(str(ROOT_DIR / "main.py"))
    return cmd


def clean_build_artifacts() -> None:
    """Remove prior PyInstaller build, dist, and spec artifacts."""
    for target in (ROOT_DIR / "build", ROOT_DIR / "dist"):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    spec_file = ROOT_DIR / "RamRevive.spec"
    if spec_file.exists():
        spec_file.unlink(missing_ok=True)


def check_pyinstaller_available(python_exe: Path) -> bool:
    """Verify PyInstaller is importable by the target Python interpreter."""
    res = subprocess.run(
        [str(python_exe), "-c", "import PyInstaller; print(PyInstaller.__version__)"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def build_executable(mode: str = "onefile", clean: bool = True) -> Path:
    """Execute PyInstaller and return the resulting RamRevive.exe path."""
    python_exe = resolve_python_executable()
    if not check_pyinstaller_available(python_exe):
        raise RuntimeError(
            f"PyInstaller is not installed in {python_exe}. "
            f"Install it with: \"{python_exe}\" -m pip install pyinstaller"
        )

    if clean:
        clean_build_artifacts()

    cmd = build_pyinstaller_command(python_exe, mode=mode, clean=clean)
    print(f"Building RamRevive ({mode}) using {python_exe}...")
    result = subprocess.run(cmd, cwd=str(ROOT_DIR), check=False)
    if result.returncode != 0:
        raise RuntimeError(f"PyInstaller exited with code {result.returncode}")

    exe_path = (
        ROOT_DIR / "dist" / "RamRevive.exe"
        if mode == "onefile"
        else ROOT_DIR / "dist" / "RamRevive" / "RamRevive.exe"
    )
    if not exe_path.exists():
        raise FileNotFoundError(f"Expected executable not found at {exe_path}")

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    print(f"Build succeeded: {exe_path} ({size_mb:.2f} MB)")
    return exe_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build RamRevive Windows executable (.exe)")
    parser.add_argument(
        "--mode",
        choices=["onefile", "onedir"],
        default="onefile",
        help="Packaging mode: single-file EXE ('onefile', default) or folder distribution ('onedir')",
    )
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Skip cleaning previous build/dist folders before building",
    )
    args = parser.parse_args(argv)

    try:
        build_executable(mode=args.mode, clean=not args.no_clean)
        return 0
    except Exception as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
