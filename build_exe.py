"""Automated Windows .exe builder for RamRevive using PyInstaller."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent

EXCLUDED_MODULES: tuple[str, ...] = (
    "matplotlib",
    "pyqtgraph",
    "numpy",
    "scipy",
    "pandas",
    "tkinter",
    "PyQt5",
    "PyQt6",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtQuick",
    "PySide6.QtQml",
    "PySide6.QtMultimedia",
    "PySide6.Qt3DCore",
    "PySide6.QtPdf",
    "PySide6.QtVirtualKeyboard",
    "PySide6.QtOpenGL",
    "PySide6.QtSql",
    "PySide6.QtTest",
)


def write_version_file(target_path: Path) -> Path:
    """Generate a PyInstaller VSVersionInfo resource file for RamRevive.exe."""
    content = """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(1, 2, 4, 0),
    prodvers=(1, 2, 4, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
          StringStruct('CompanyName', 'RamRevive'),
          StringStruct('FileDescription', 'RamRevive - Windows Memory Optimizer'),
          StringStruct('FileVersion', '1.2.4.0'),
          StringStruct('InternalName', 'RamRevive'),
          StringStruct('LegalCopyright', 'RamRevive Open Source'),
          StringStruct('OriginalFilename', 'RamRevive.exe'),
          StringStruct('ProductName', 'RamRevive'),
          StringStruct('ProductVersion', '1.2.4.0'),
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    target_path.write_text(content, encoding="utf-8")
    return target_path


def resolve_python_executable() -> Path:
    """Prefer the project's .venv Python interpreter when present."""
    venv_python = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    if venv_python.exists():
        return venv_python
    return Path(sys.executable)


def resolve_exe_icon_path() -> Path:
    """Prefer taskbar.ico for the Windows executable/taskbar icon, falling back to icon.ico."""
    taskbar_icon = ROOT_DIR / "assets" / "taskbar.ico"
    if taskbar_icon.exists():
        return taskbar_icon
    return ROOT_DIR / "assets" / "icon.ico"


def resolve_exe_manifest_path() -> Path:
    """Return custom Windows PerMonitorV2 application manifest path."""
    return ROOT_DIR / "assets" / "ramrevive.exe.manifest"


def build_pyinstaller_command(
    python_exe: Path,
    mode: str = "onefile",
    clean: bool = True,
    version_file: Path | None = None,
    manifest_file: Path | None = None,
) -> list[str]:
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
    for mod in EXCLUDED_MODULES:
        cmd.extend(["--exclude-module", mod])
    icon_path = resolve_exe_icon_path()
    if icon_path.exists():
        cmd.extend(["--icon", str(icon_path)])
    eff_manifest = manifest_file or resolve_exe_manifest_path()
    if eff_manifest.exists():
        cmd.extend(["--manifest", str(eff_manifest)])
    if version_file is not None and version_file.exists():
        cmd.extend(["--version-file", str(version_file)])
    if clean:
        cmd.append("--clean")
    cmd.append(str(ROOT_DIR / "main.py"))
    return cmd


def clean_build_artifacts() -> None:
    """Remove prior PyInstaller build, dist, and spec artifacts."""
    for target in (ROOT_DIR / "build", ROOT_DIR / "dist"):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    for file_target in (ROOT_DIR / "RamRevive.spec", ROOT_DIR / "version_info.txt"):
        if file_target.exists():
            file_target.unlink(missing_ok=True)


def check_pyinstaller_available(python_exe: Path) -> bool:
    """Verify PyInstaller is importable by the target Python interpreter."""
    res = subprocess.run(
        [str(python_exe), "-c", "import PyInstaller; print(PyInstaller.__version__)"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def build_executable(
    mode: str = "onefile",
    clean: bool = True,
    copy_to_root: bool = True,
    cleanup_temp: bool = True,
) -> Path:
    """Execute PyInstaller and return the resulting RamRevive.exe path."""
    python_exe = resolve_python_executable()
    if not check_pyinstaller_available(python_exe):
        raise RuntimeError(
            f"PyInstaller is not installed in {python_exe}. "
            f"Install it with: \"{python_exe}\" -m pip install pyinstaller"
        )

    if clean:
        clean_build_artifacts()

    version_file = write_version_file(ROOT_DIR / "version_info.txt")
    cmd = build_pyinstaller_command(
        python_exe, mode=mode, clean=clean, version_file=version_file
    )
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

    final_path = exe_path
    if mode == "onefile" and copy_to_root:
        root_exe = ROOT_DIR / "RamRevive.exe"
        shutil.copy2(exe_path, root_exe)
        final_path = root_exe
        if cleanup_temp:
            clean_build_artifacts()

    size_mb = final_path.stat().st_size / (1024 * 1024)
    print(f"Build succeeded: {final_path} ({size_mb:.2f} MB)")
    return final_path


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
    parser.add_argument(
        "--no-copy-root",
        action="store_true",
        help="Leave onefile RamRevive.exe inside dist\\ instead of copying to project root",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep intermediate PyInstaller build/, dist/, and RamRevive.spec files",
    )
    args = parser.parse_args(argv)

    try:
        build_executable(
            mode=args.mode,
            clean=not args.no_clean,
            copy_to_root=not args.no_copy_root,
            cleanup_temp=not args.keep_temp,
        )
        return 0
    except Exception as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
