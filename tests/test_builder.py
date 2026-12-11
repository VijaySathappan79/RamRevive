"""Tests for the RamRevive Windows .exe builder."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import pytest

import build_exe
import build_msix


def test_build_pyinstaller_command_modes() -> None:
    py = Path(r"d:\RamRevive\.venv\Scripts\python.exe")
    cmd_onefile = build_exe.build_pyinstaller_command(py, mode="onefile", clean=True)
    assert "-m" in cmd_onefile and "PyInstaller" in cmd_onefile
    assert "--onefile" in cmd_onefile
    assert "--clean" in cmd_onefile
    assert "--windowed" in cmd_onefile
    assert any("taskbar.ico" in arg for arg in cmd_onefile)
    assert "--manifest" in cmd_onefile
    assert any("ramrevive.exe.manifest" in arg for arg in cmd_onefile)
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


def test_msix_manifest_logos_and_staging(tmp_path: Path) -> None:
    fake_onedir = tmp_path / "onedir"
    fake_onedir.mkdir()
    (fake_onedir / "RamRevive.exe").write_text("exe", encoding="utf-8")

    staging = tmp_path / "staging"
    out = build_msix.stage_msix_layout(
        onedir_path=fake_onedir,
        staging_dir=staging,
        manifest_template=build_exe.ROOT_DIR / "AppxManifest.xml",
        icon_path=build_exe.ROOT_DIR / "assets" / "icon.ico",
        identity_name="TestPub.RamRevive",
        publisher="CN=12345678-1234-1234-1234-1234567890AB",
        publisher_display_name="Test Publisher",
        version="1.2.3.0",
    )

    manifest_path = out / "AppxManifest.xml"
    assert manifest_path.is_file()
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    base_ns = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}"
    ident = root.find(f"{base_ns}Identity")
    assert ident is not None
    assert ident.get("Name") == "TestPub.RamRevive"
    assert ident.get("Publisher") == "CN=12345678-1234-1234-1234-1234567890AB"
    assert ident.get("Version") == "1.2.3.0"
    pub_disp = root.find(f"{base_ns}Properties/{base_ns}PublisherDisplayName")
    assert pub_disp is not None and pub_disp.text == "Test Publisher"

    for logo_name in (
        "StoreLogo.png",
        "StoreLogo.scale-200.png",
        "Square44x44Logo.png",
        "Square44x44Logo.scale-200.png",
        "Square44x44Logo.targetsize-48_altform-unplated.png",
        "Square44x44Logo.targetsize-256_altform-unplated.png",
        "Square150x150Logo.png",
        "Square150x150Logo.scale-200.png",
        "Wide310x150Logo.png",
        "Wide310x150Logo.scale-200.png",
    ):
        logo_file = out / "Assets" / logo_name
        assert logo_file.is_file() and logo_file.stat().st_size > 100

    # Add required _internal runtime assets so validate_msix_staging can check full layout
    internal_assets = out / "_internal" / "assets"
    internal_assets.mkdir(parents=True, exist_ok=True)
    (out / "_internal" / "config.json").write_text("{}", encoding="utf-8")
    (internal_assets / "icon.ico").write_bytes((build_exe.ROOT_DIR / "assets" / "icon.ico").read_bytes())
    (internal_assets / "taskbar.ico").write_bytes((build_exe.ROOT_DIR / "assets" / "taskbar.ico").read_bytes())

    info = build_msix.validate_msix_staging(out)
    assert info["name"] == "TestPub.RamRevive"
    assert info["architecture"] == "x64"

    # Reject placeholder publisher
    build_msix.render_manifest(
        template_path=build_exe.ROOT_DIR / "AppxManifest.xml",
        dest_path=out / "AppxManifest.xml",
        publisher="CN=00000000-0000-0000-0000-000000000000",
    )
    with pytest.raises(ValueError, match="placeholder Identity Publisher"):
        build_msix.validate_msix_staging(out)

    # Reject non-zero revision number (Microsoft Store rule)
    build_msix.render_manifest(
        template_path=build_exe.ROOT_DIR / "AppxManifest.xml",
        dest_path=out / "AppxManifest.xml",
        version="1.2.0.1",
    )
    with pytest.raises(ValueError, match="Revision.*to be 0"):
        build_msix.validate_msix_staging(out)

    # Verify .msixupload zip creation
    dummy_msix = tmp_path / "RamRevive_1.2.1.0_x64.msix"
    dummy_msix.write_bytes(b"MSIXDATA")
    upload_file = build_msix.create_msixupload(dummy_msix)
    assert upload_file.is_file() and upload_file.suffix == ".msixupload"

    # Verify resolve_writable_dir uses %LOCALAPPDATA%\RamRevive directly when MSIX-packaged
    import main as main_mod

    with (
        patch("core.windows_api.is_msix_packaged", return_value=True),
        patch.dict("os.environ", {"LOCALAPPDATA": str(tmp_path / "LocalApp")}),
    ):
        resolved_w = main_mod.resolve_writable_dir(tmp_path / "readonly_windowsapps")
        assert resolved_w == tmp_path / "LocalApp" / "RamRevive"
        assert (resolved_w / "data").is_dir()

    listing_logos = build_msix.export_store_listing_logos(
        build_exe.ROOT_DIR / "assets" / "icon.ico",
        out_dir=tmp_path / "listing_logos",
    )
    assert (tmp_path / "listing_logos" / "StoreLogo_300x300.png").is_file()
    assert len(listing_logos) == 13

    from core.windows_api import is_msix_packaged

    assert isinstance(is_msix_packaged(), bool)
