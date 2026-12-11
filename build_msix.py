"""Automated Microsoft Store MSIX preparation and packaging tool for RamRevive."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from build_exe import ROOT_DIR, build_executable, clean_build_artifacts

_ZERO_GUID_RE = re.compile(r"^CN=0+(-0+){4}$", re.IGNORECASE)
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _find_windows_sdk_tool(exe_name: str) -> Path | None:
    """Locate a Windows SDK x64 tool (e.g., makeappx.exe, signtool.exe)."""
    on_path = shutil.which(exe_name)
    if on_path:
        return Path(on_path)

    kits_root = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin"
    if not kits_root.exists():
        return None

    candidates: list[Path] = []
    for sdk_dir in sorted(kits_root.iterdir(), reverse=True):
        candidate = sdk_dir / "x64" / exe_name
        if candidate.is_file():
            candidates.append(candidate)
    return candidates[0] if candidates else None


def find_makeappx() -> Path | None:
    """Locate Windows SDK makeappx.exe (preferring x64)."""
    return _find_windows_sdk_tool("makeappx.exe")


def find_signtool() -> Path | None:
    """Locate Windows SDK signtool.exe (preferring x64)."""
    return _find_windows_sdk_tool("signtool.exe")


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


def _load_trimmed_icon_pixmap(icon_path: Path):
    """Load icon at highest resolution and crop surrounding dead transparent rim for full-bleed Store tiles."""
    from PySide6.QtCore import QRect
    from PySide6.QtGui import QIcon, QImage, QPixmap

    if not icon_path.exists():
        return QPixmap()

    img = QImage(str(icon_path))
    if img.isNull():
        pix = QIcon(str(icon_path)).pixmap(512, 512)
        if pix.isNull():
            return QPixmap()
        img = pix.toImage()

    img = img.convertToFormat(QImage.Format.Format_RGBA8888)
    w, h = img.width(), img.height()
    min_x, min_y = w, h
    max_x, max_y = -1, -1
    for y in range(h):
        for x in range(w):
            if img.pixelColor(x, y).alpha() > 24:
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y

    if max_x > min_x and max_y > min_y:
        side = max(max_x - min_x + 1, max_y - min_y + 1)
        cx = (min_x + max_x) / 2.0
        cy = (min_y + max_y) / 2.0
        sx = max(0, int(round(cx - side / 2.0)))
        sy = max(0, int(round(cy - side / 2.0)))
        sw = min(side, w - sx)
        sh = min(side, h - sy)
        img = img.copy(QRect(sx, sy, sw, sh))

    return QPixmap.fromImage(img)


def generate_store_logos(icon_path: Path, assets_out_dir: Path) -> list[Path]:
    """Generate crisp base and HiDPI/unplated PNG Store tile assets at full visual size."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QPainter, QPixmap
    from PySide6.QtWidgets import QApplication

    assets_out_dir.mkdir(parents=True, exist_ok=True)
    if QApplication.instance() is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        QApplication([])

    src_pix = _load_trimmed_icon_pixmap(icon_path)

    # (filename, width, height, background, pad_ratio)
    specs: list[tuple[str, int, int, QColor, float]] = [
        ("StoreLogo.png", 50, 50, QColor(0, 0, 0, 0), 0.0),
        ("StoreLogo.scale-200.png", 100, 100, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.png", 44, 44, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.scale-200.png", 88, 88, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.targetsize-32_altform-unplated.png", 32, 32, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.targetsize-48_altform-unplated.png", 48, 48, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.targetsize-64_altform-unplated.png", 64, 64, QColor(0, 0, 0, 0), 0.0),
        ("Square44x44Logo.targetsize-256_altform-unplated.png", 256, 256, QColor(0, 0, 0, 0), 0.0),
        ("Square150x150Logo.png", 150, 150, QColor(0, 0, 0, 0), 0.02),
        ("Square150x150Logo.scale-200.png", 300, 300, QColor(0, 0, 0, 0), 0.02),
        ("Wide310x150Logo.png", 310, 150, QColor("#0A0C10"), 0.08),
        ("Wide310x150Logo.scale-200.png", 620, 300, QColor("#0A0C10"), 0.08),
    ]
    written: list[Path] = []
    for filename, w, h, bg, pad_ratio in specs:
        canvas = QPixmap(w, h)
        canvas.fill(bg)
        if not src_pix.isNull():
            painter = QPainter(canvas)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            pad = int(round(min(w, h) * pad_ratio))
            box = max(1, min(w, h) - pad * 2)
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


def _read_png_dimensions(png_path: Path) -> tuple[int, int]:
    """Read (width, height) from a PNG IHDR chunk and verify PNG magic bytes."""
    data = png_path.read_bytes()
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header in asset: {png_path}")
    return struct.unpack(">II", data[16:24])


def validate_msix_staging(staging_dir: Path) -> dict[str, object]:
    """Validate staged MSIX manifest, identity, assets, payload paths, and x64 binaries."""
    manifest_path = staging_dir / "AppxManifest.xml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing AppxManifest.xml in staging: {staging_dir}")

    tree = ET.parse(manifest_path)
    root = tree.getroot()
    ns = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}"
    uap_ns = "{http://schemas.microsoft.com/appx/manifest/uap/windows10}"
    rescap_ns = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities}"

    ident = root.find(f"{ns}Identity")
    if ident is None:
        raise ValueError("AppxManifest.xml missing <Identity> element.")

    name = (ident.get("Name") or "").strip()
    publisher = (ident.get("Publisher") or "").strip()
    version = (ident.get("Version") or "").strip()
    arch = (ident.get("ProcessorArchitecture") or "").strip()

    if not name or name.startswith("YOUR_") or name == "VijaySathappan79.RamRevive":
        raise ValueError(f"Unregistered or placeholder Identity Name: {name!r}")
    if not publisher.startswith("CN=") or _ZERO_GUID_RE.match(publisher):
        raise ValueError(f"Invalid or placeholder Identity Publisher: {publisher!r}")
    if not _VERSION_RE.match(version):
        raise ValueError(f"Invalid 4-part MSIX Version: {version!r}")
    if version.split(".")[3] != "0":
        raise ValueError(
            f"Microsoft Store requires the 4th version number (Revision) to be 0, got {version!r} "
            "(e.g., use 1.2.1.0 instead of 1.2.0.1)."
        )
    if arch != "x64":
        raise ValueError(f"Expected ProcessorArchitecture='x64', got {arch!r}")

    pub_el = root.find(f"{ns}Properties/{ns}PublisherDisplayName")
    pub_display = (pub_el.text or "").strip() if pub_el is not None else ""
    if not pub_display:
        raise ValueError("AppxManifest.xml missing <PublisherDisplayName>.")

    tdf = root.find(f"{ns}Dependencies/{ns}TargetDeviceFamily")
    if tdf is None or tdf.get("Name") != "Windows.Desktop":
        raise ValueError("AppxManifest.xml must target Windows.Desktop.")

    cap = root.find(f"{ns}Capabilities/{rescap_ns}Capability")
    if cap is None or cap.get("Name") != "runFullTrust":
        raise ValueError("AppxManifest.xml missing rescap:Capability Name='runFullTrust'.")

    app_el = root.find(f"{ns}Applications/{ns}Application")
    if app_el is None or app_el.get("EntryPoint") != "Windows.FullTrustApplication":
        raise ValueError("Application must set EntryPoint='Windows.FullTrustApplication'.")
    exe_rel = (app_el.get("Executable") or "RamRevive.exe").replace("\\", "/")
    if not (staging_dir / exe_rel).is_file():
        raise FileNotFoundError(f"Application executable missing from staging: {exe_rel}")

    required_payload = [
        staging_dir / "RamRevive.exe",
        staging_dir / "_internal" / "config.json",
        staging_dir / "_internal" / "assets" / "icon.ico",
        staging_dir / "_internal" / "assets" / "taskbar.ico",
    ]
    for req_file in required_payload:
        if not req_file.is_file():
            raise FileNotFoundError(f"Required runtime file missing from MSIX staging: {req_file}")

    exe_path = staging_dir / exe_rel
    if sys.platform == "win32" and exe_path.stat().st_size > 1024:
        try:
            import win32api  # type: ignore

            hmod = win32api.LoadLibraryEx(str(exe_path), 0, 2)  # LOAD_LIBRARY_AS_DATAFILE
            try:
                manifest_xml = win32api.LoadResource(hmod, 24, 1).decode("utf-8", errors="replace")
            finally:
                win32api.FreeLibrary(hmod)
            if "PerMonitorV2" not in manifest_xml:
                raise ValueError(
                    f"Embedded Win32 manifest in {exe_rel} is missing PerMonitorV2 DPI awareness."
                )
        except ImportError:
            pass

    expected_logo_dims = {
        "Assets/StoreLogo.png": (50, 50),
        "Assets/Square44x44Logo.png": (44, 44),
        "Assets/Square150x150Logo.png": (150, 150),
        "Assets/Wide310x150Logo.png": (310, 150),
    }
    logo_el = root.find(f"{ns}Properties/{ns}Logo")
    ve_el = app_el.find(f"{uap_ns}VisualElements")
    dt_el = ve_el.find(f"{uap_ns}DefaultTile") if ve_el is not None else None
    referenced = [
        logo_el.text.strip() if logo_el is not None and logo_el.text else "",
        ve_el.get("Square150x150Logo", "") if ve_el is not None else "",
        ve_el.get("Square44x44Logo", "") if ve_el is not None else "",
        dt_el.get("Wide310x150Logo", "") if dt_el is not None else "",
    ]
    for rel in referenced:
        norm = rel.replace("\\", "/")
        asset_path = staging_dir / norm
        if not norm or not asset_path.is_file():
            raise FileNotFoundError(f"Manifest logo asset missing: {rel}")
        dims = _read_png_dimensions(asset_path)
        if norm in expected_logo_dims and dims != expected_logo_dims[norm]:
            raise ValueError(f"Asset {norm} has dimensions {dims}, expected {expected_logo_dims[norm]}")

    pe_count = 0
    for fpath in staging_dir.rglob("*"):
        if not fpath.is_file():
            continue
        rel_str = fpath.relative_to(staging_dir).as_posix()
        if any(bad in rel_str for bad in ("__pycache__", ".pytest_cache")) or rel_str.lower().endswith(".pdb"):
            raise ValueError(f"Unwanted artifact in MSIX staging: {rel_str}")
        if fpath.suffix.lower() in (".exe", ".dll", ".pyd"):
            raw = fpath.read_bytes()
            if len(raw) >= 0x40 and raw[:2] == b"MZ":
                pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
                if pe_off + 6 <= len(raw):
                    mach = struct.unpack_from("<H", raw, pe_off + 4)[0]
                    if mach != 0x8664:
                        raise ValueError(f"Non-x64 PE binary ({hex(mach)}) in staging: {rel_str}")
                    pe_count += 1

    return {
        "name": name,
        "publisher": publisher,
        "publisher_display_name": pub_display,
        "version": version,
        "architecture": arch,
        "x64_binaries": pe_count,
    }


def validate_msix_package(msix_path: Path) -> dict[str, object]:
    """Verify packed .msix ZIP/OPC structure, BlockMap, Content_Types, and AppxManifest."""
    if not msix_path.is_file():
        raise FileNotFoundError(f"MSIX file not found: {msix_path}")
    with zipfile.ZipFile(msix_path, "r") as zf:
        corrupt = zf.testzip()
        if corrupt is not None:
            raise ValueError(f"Corrupt entry inside MSIX archive: {corrupt}")
        names = set(zf.namelist())
        for req in ("AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml", "RamRevive.exe"):
            if req not in names:
                raise ValueError(f"Missing required MSIX entry: {req}")
        return {
            "entries": len(names),
            "size_mb": round(msix_path.stat().st_size / (1024 * 1024), 2),
        }


def create_msixupload(msix_path: Path, upload_path: Path | None = None) -> Path:
    """Wrap a validated .msix package in a Microsoft Store .msixupload container."""
    if not msix_path.is_file():
        raise FileNotFoundError(f"Cannot build .msixupload; missing {msix_path}")
    out_path = upload_path or msix_path.with_suffix(".msixupload")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.write(msix_path, arcname=msix_path.name)
    with zipfile.ZipFile(out_path, "r") as zf:
        if zf.testzip() is not None or msix_path.name not in zf.namelist():
            raise RuntimeError(f"Created .msixupload failed integrity check: {out_path}")
    return out_path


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

    src_pix = _load_trimmed_icon_pixmap(icon_path)

    canvas = QPixmap(300, 300)
    canvas.fill(QColor(0, 0, 0, 0))
    if not src_pix.isNull():
        painter = QPainter(canvas)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        scaled = src_pix.scaled(
            300, 300, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
        )
        painter.drawPixmap((300 - scaled.width()) // 2, (300 - scaled.height()) // 2, scaled)
        painter.end()
    hi_logo = target_dir / "StoreLogo_300x300.png"
    canvas.save(str(hi_logo), "PNG")
    written.append(hi_logo)
    return written


def build_msix_package(
    version: str = "1.2.4.0",
    identity_name: str | None = None,
    publisher: str | None = None,
    publisher_display_name: str | None = None,
    skip_pyinstaller: bool = False,
    output_path: Path | None = None,
    build_upload: bool = True,
    sign_pfx: Path | None = None,
    sign_password: str | None = None,
    cleanup_staging: bool = True,
) -> tuple[Path, bool]:
    """
    Build PyInstaller ONEDIR bundle, stage Store assets + AppxManifest.xml,
    validate staging, pack .msix via Windows SDK makeappx.exe, optionally sign
    with a caller-supplied certificate, and generate .msixupload for Partner Center.
    Returns (output_or_staging_path, packed_bool).
    """
    onedir_dir = ROOT_DIR / "dist" / "RamRevive"
    if not skip_pyinstaller:
        # Clean only PyInstaller work/onedir folders so preserved dist\*.msix builds stay intact
        for stale in (ROOT_DIR / "build", onedir_dir):
            if stale.exists():
                shutil.rmtree(stale, ignore_errors=True)
        build_executable(mode="onedir", clean=False, copy_to_root=False, cleanup_temp=False)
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
    staging_info = validate_msix_staging(staging_dir)
    print(
        f"Validated MSIX staging: {staging_info['name']} v{staging_info['version']} "
        f"({staging_info['architecture']}, {staging_info['x64_binaries']} x64 binaries)"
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

    if sign_pfx is not None:
        signtool = find_signtool()
        if signtool is None:
            raise RuntimeError("signtool.exe not found in Windows SDK; cannot sign .msix")
        sign_cmd = [str(signtool), "sign", "/fd", "SHA256", "/f", str(sign_pfx)]
        if sign_password:
            sign_cmd.extend(["/p", sign_password])
        sign_cmd.append(str(msix_out))
        sres = subprocess.run(sign_cmd, capture_output=True, text=True, check=False)
        if sres.returncode != 0:
            raise RuntimeError(f"signtool failed ({sres.returncode}): {sres.stderr or sres.stdout}")
        print(f"Signed MSIX package: {msix_out}")

    pkg_info = validate_msix_package(msix_out)
    print(f"MSIX build succeeded: {msix_out} ({pkg_info['size_mb']:.2f} MB, {pkg_info['entries']} entries)")

    if build_upload:
        upload_out = create_msixupload(msix_out)
        up_mb = upload_out.stat().st_size / (1024 * 1024)
        print(f"MSIXUPLOAD build succeeded: {upload_out} ({up_mb:.2f} MB)")

    if cleanup_staging:
        shutil.rmtree(staging_dir, ignore_errors=True)
        for stale in (ROOT_DIR / "build", onedir_dir):
            if stale.exists():
                shutil.rmtree(stale, ignore_errors=True)
        for f in (ROOT_DIR / "RamRevive.spec", ROOT_DIR / "version_info.txt"):
            if f.exists():
                f.unlink(missing_ok=True)
    return msix_out, True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare and build Microsoft Store MSIX for RamRevive")
    parser.add_argument("--version", default="1.2.4.0", help="4-part MSIX version (default: 1.2.4.0; revision must be 0)")
    parser.add_argument("--identity-name", default=None, help="Reserved Partner Center Package/Identity/Name")
    parser.add_argument("--publisher", default=None, help="Reserved Partner Center Publisher CN=...")
    parser.add_argument("--publisher-display-name", default=None, help="Partner Center PublisherDisplayName")
    parser.add_argument(
        "--skip-pyinstaller",
        action="store_true",
        help="Reuse existing dist\\RamRevive ONEDIR build instead of rebuilding",
    )
    parser.add_argument(
        "--no-msixupload",
        action="store_true",
        help="Skip wrapping the validated .msix into a Store .msixupload archive",
    )
    parser.add_argument("--sign-pfx", default=None, help="Optional .pfx certificate for local sideload signing")
    parser.add_argument("--sign-password", default=None, help="Optional password for --sign-pfx")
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
            build_upload=not args.no_msixupload,
            sign_pfx=Path(args.sign_pfx) if args.sign_pfx else None,
            sign_password=args.sign_password,
        )
        return 0
    except Exception as exc:
        print(f"MSIX packaging failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
