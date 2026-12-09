"""Automated Microsoft Store MSIX preparation and packaging tool for RamRevive."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from build_exe import ROOT_DIR, build_executable, clean_build_artifacts


def find_makeappx() -> Path | None:
    """Locate Windows SDK makeappx.exe (preferring x64)."""
    on_path = shutil.which("makeappx.exe")
    if on_path:
        return Path(on_path)

    kits_root = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin"
    if not kits_root.exists():
        return None

    candidates: list[Path] = []
    for sdk_dir in sorted(kits_root.iterdir(), reverse=True):
        candidate = sdk_dir / "x64" / "makeappx.exe"
        if candidate.is_file():
            candidates.append(candidate)
    return candidates[0] if candidates else None


def render_manifest(
    template_path: Path,
    dest_path: Path,
    identity_name: str | None = None,
    publisher: str | None = None,
    publisher_display_name: str | None = None,
    version: str | None = None,
) -> Path:
    """Copy and optionally customize AppxManifest.xml with Partner Center identity values."""
    ns_map = {
        "": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
        "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
        "rescap": "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities",
    }
    for prefix, uri in ns_map.items():
        ET.register_namespace(prefix, uri)

    tree = ET.parse(template_path)
    root = tree.getroot()
    base_ns = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}"

    identity_el = root.find(f"{base_ns}Identity")
    if identity_el is not None:
        if identity_name:
            identity_el.set("Name", identity_name.strip())
        if publisher:
            identity_el.set("Publisher", publisher.strip())
        if version:
            identity_el.set("Version", version.strip())

    if publisher_display_name:
        pub_el = root.find(f"{base_ns}Properties/{base_ns}PublisherDisplayName")
        if pub_el is not None:
            pub_el.text = publisher_display_name.strip()

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(dest_path, encoding="utf-8", xml_declaration=True)
    return dest_path


def generate_store_logos(icon_path: Path, assets_out_dir: Path) -> list[Path]:
    """Generate clean PNG Microsoft Store tile/logo assets from RamRevive's .ico icon."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
    from PySide6.QtWidgets import QApplication

    assets_out_dir.mkdir(parents=True, exist_ok=True)
    if QApplication.instance() is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        QApplication([])

    src_pix = QPixmap(str(icon_path)) if icon_path.exists() else QPixmap()
    if src_pix.isNull() and icon_path.exists():
        src_pix = QIcon(str(icon_path)).pixmap(256, 256)

    specs: list[tuple[str, int, int, QColor]] = [
        ("StoreLogo.png", 50, 50, QColor(0, 0, 0, 0)),
        ("Square44x44Logo.png", 44, 44, QColor(0, 0, 0, 0)),
        ("Square150x150Logo.png", 150, 150, QColor(0, 0, 0, 0)),
        ("Wide310x150Logo.png", 310, 150, QColor("#0A0C10")),
    ]
    written: list[Path] = []
    for filename, w, h, bg in specs:
        canvas = QPixmap(w, h)
        canvas.fill(bg)
        if not src_pix.isNull():
            painter = QPainter(canvas)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            pad = max(2, int(min(w, h) * 0.10))
            box = min(w, h) - pad * 2
            scaled = src_pix.scaled(
                box,
                box,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            x = (w - scaled.width()) // 2
            y = (h - scaled.height()) // 2
            painter.drawPixmap(x, y, scaled)
            painter.end()
        out_file = assets_out_dir / filename
        canvas.save(str(out_file), "PNG")
        written.append(out_file)
    return written


def stage_msix_layout(
    onedir_path: Path,
    staging_dir: Path,
    manifest_template: Path,
    icon_path: Path,
    identity_name: str | None = None,
    publisher: str | None = None,
    publisher_display_name: str | None = None,
    version: str | None = None,
) -> Path:
    """Assemble the complete MSIX staging directory from a PyInstaller onedir build."""
    if not onedir_path.is_dir() or not (onedir_path / "RamRevive.exe").is_file():
        raise FileNotFoundError(
            f"Valid ONEDIR build with RamRevive.exe not found at {onedir_path}"
        )

    if staging_dir.exists():
        shutil.rmtree(staging_dir, ignore_errors=True)
    shutil.copytree(onedir_path, staging_dir)

    render_manifest(
        template_path=manifest_template,
        dest_path=staging_dir / "AppxManifest.xml",
        identity_name=identity_name,
        publisher=publisher,
        publisher_display_name=publisher_display_name,
        version=version,
    )
    generate_store_logos(icon_path, staging_dir / "Assets")
    return staging_dir


def export_store_listing_logos(icon_path: Path, out_dir: Path | None = None) -> list[Path]:
    """Export crisp Partner Center listing PNGs (including 300x300 main Store logo) into store_assets/logos/."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
    from PySide6.QtWidgets import QApplication

    target_dir = out_dir or (ROOT_DIR / "store_assets" / "logos")
    written = generate_store_logos(icon_path, target_dir)

    if QApplication.instance() is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        QApplication([])

    src_pix = QPixmap(str(icon_path)) if icon_path.exists() else QPixmap()
    if src_pix.isNull() and icon_path.exists():
        src_pix = QIcon(str(icon_path)).pixmap(512, 512)

    canvas = QPixmap(300, 300)
    canvas.fill(QColor(0, 0, 0, 0))
    if not src_pix.isNull():
        painter = QPainter(canvas)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        scaled = src_pix.scaled(
            264, 264, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
        )
        painter.drawPixmap((300 - scaled.width()) // 2, (300 - scaled.height()) // 2, scaled)
        painter.end()
    hi_logo = target_dir / "StoreLogo_300x300.png"
    canvas.save(str(hi_logo), "PNG")
    written.append(hi_logo)
    return written


def build_msix_package(
    version: str = "1.2.0.0",
    identity_name: str | None = None,
    publisher: str | None = None,
    publisher_display_name: str | None = None,
    skip_pyinstaller: bool = False,
    output_path: Path | None = None,
    cleanup_staging: bool = True,
) -> tuple[Path, bool]:
    """
    Build PyInstaller ONEDIR bundle, stage Store assets + AppxManifest.xml,
    and pack .msix via Windows SDK makeappx.exe when available.
    Returns (output_or_staging_path, packed_bool).
    """
    onedir_dir = ROOT_DIR / "dist" / "RamRevive"
    if not skip_pyinstaller:
        build_executable(mode="onedir", clean=True, copy_to_root=False, cleanup_temp=False)
    elif not (onedir_dir / "RamRevive.exe").is_file():
        raise FileNotFoundError(
            f"--skip-pyinstaller specified, but {onedir_dir / 'RamRevive.exe'} does not exist."
        )

    staging_dir = ROOT_DIR / "build" / "msix_staging"
    icon_src = ROOT_DIR / "assets" / "icon.ico"
    if not icon_src.exists():
        icon_src = ROOT_DIR / "assets" / "taskbar.ico"

    stage_msix_layout(
        onedir_path=onedir_dir,
        staging_dir=staging_dir,
        manifest_template=ROOT_DIR / "AppxManifest.xml",
        icon_path=icon_src,
        identity_name=identity_name,
        publisher=publisher,
        publisher_display_name=publisher_display_name,
        version=version,
    )

    makeappx = find_makeappx()
    msix_out = output_path or (ROOT_DIR / "dist" / f"RamRevive_{version}_x64.msix")
    msix_out.parent.mkdir(parents=True, exist_ok=True)

    if makeappx is None:
        print(f"MSIX staging ready at: {staging_dir}")
        print(
            "Windows SDK makeappx.exe was not found. Install Windows SDK or use MSIX Packaging Tool "
            "pointing at the staged directory."
        )
        return staging_dir, False

    res = subprocess.run(
        [str(makeappx), "pack", "/o", "/d", str(staging_dir), "/p", str(msix_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"makeappx failed ({res.returncode}): {res.stderr or res.stdout}")

    size_mb = msix_out.stat().st_size / (1024 * 1024)
    print(f"MSIX build succeeded: {msix_out} ({size_mb:.2f} MB)")
    if cleanup_staging:
        shutil.rmtree(staging_dir, ignore_errors=True)
        # Keep msix_out; clean temporary build folder & spec if desired
        if (ROOT_DIR / "build").exists():
            shutil.rmtree(ROOT_DIR / "build", ignore_errors=True)
        for f in (ROOT_DIR / "RamRevive.spec", ROOT_DIR / "version_info.txt"):
            if f.exists():
                f.unlink(missing_ok=True)
    return msix_out, True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare and build Microsoft Store MSIX for RamRevive")
    parser.add_argument("--version", default="1.2.0.0", help="4-part MSIX version (default: 1.2.0.0)")
    parser.add_argument("--identity-name", default=None, help="Reserved Partner Center Package/Identity/Name")
    parser.add_argument("--publisher", default=None, help="Reserved Partner Center Publisher CN=...")
    parser.add_argument("--publisher-display-name", default=None, help="Partner Center PublisherDisplayName")
    parser.add_argument(
        "--skip-pyinstaller",
        action="store_true",
        help="Reuse existing dist\\RamRevive ONEDIR build instead of rebuilding",
    )
    parser.add_argument(
        "--clean-all",
        action="store_true",
        help="Remove build/dist/spec artifacts and exit cleanly",
    )
    parser.add_argument(
        "--export-store-assets",
        action="store_true",
        help="Export crisp Partner Center Store PNG logos to store_assets\\logos\\ and exit",
    )
    args = parser.parse_args(argv)

    if args.clean_all:
        clean_build_artifacts()
        print("Cleaned PyInstaller/MSIX build artifacts.")
        return 0

    if args.export_store_assets:
        icon_src = ROOT_DIR / "assets" / "icon.ico"
        if not icon_src.exists():
            icon_src = ROOT_DIR / "assets" / "taskbar.ico"
        files = export_store_listing_logos(icon_src)
        print(f"Exported {len(files)} Store PNG logos to {ROOT_DIR / 'store_assets' / 'logos'}")
        return 0

    try:
        build_msix_package(
            version=args.version,
            identity_name=args.identity_name,
            publisher=args.publisher,
            publisher_display_name=args.publisher_display_name,
            skip_pyinstaller=args.skip_pyinstaller,
        )
        return 0
    except Exception as exc:
        print(f"MSIX packaging failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
