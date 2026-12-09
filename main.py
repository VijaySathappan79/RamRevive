"""Application entry point for RamRevive."""

from __future__ import annotations

import ctypes
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path


def resolve_base_dir() -> Path:
    """Resolve base directory cleanly for both source execution and PyInstaller bundles."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def configure_logging(base_dir: Path, level_name: str = "INFO") -> None:
    log_dir = base_dir / "data"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "ramrevive.log"

    level = getattr(logging, level_name.upper(), logging.INFO)
    handlers: list[logging.Handler] = [
        RotatingFileHandler(log_file, maxBytes=1_048_576, backupCount=3, encoding="utf-8")
    ]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


def main() -> int:
    base_dir = resolve_base_dir()
    configure_logging(base_dir)
    logger = logging.getLogger("ramrevive.main")

    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("RamRevive.App.1.2")
        except Exception:
            pass
    else:
        logger.warning("RamRevive is designed for Windows 10/11; running in limited mode.")

    try:
        from PySide6.QtGui import QIcon
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        logger.critical("PySide6 is required to run RamRevive: %s", exc)
        print("Error: Missing PySide6 dependency. Run: pip install -r requirements.txt", file=sys.stderr)
        return 1

    from ui.dashboard import RamReviveMainWindow

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("RamRevive")
    app.setOrganizationName("RamRevive")
    icon_path = base_dir / "assets" / "icon.ico"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    window = RamReviveMainWindow(base_dir=base_dir)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
