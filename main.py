"""Application entry point for RamRevive."""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path


def resolve_base_dir() -> Path:
    """Resolve executable or script directory for source runs and frozen bundles."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resolve_resource_dir() -> Path:
    """Resolve bundled read-only assets directory (_MEIPASS when frozen)."""
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resolve_writable_dir(base_dir: Path) -> Path:
    """Use %LOCALAPPDATA%\\RamRevive when MSIX-packaged or when base_dir is read-only."""
    local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home())
    fallback = Path(local_app_data) / "RamRevive"
    if sys.platform == "win32":
        try:
            from core.windows_api import is_msix_packaged

            if is_msix_packaged():
                (fallback / "data").mkdir(parents=True, exist_ok=True)
                return fallback
        except Exception:
            pass
    try:
        test_dir = base_dir / "data"
        test_dir.mkdir(parents=True, exist_ok=True)
        probe = test_dir / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return base_dir
    except OSError:
        (fallback / "data").mkdir(parents=True, exist_ok=True)
        return fallback


def resolve_icon_file(resource_dir: Path, filename: str, fallback: str = "icon.ico") -> Path:
    """Locate an icon in bundled assets with clean fallback."""
    primary = resource_dir / "assets" / filename
    if primary.exists():
        return primary
    return resource_dir / "assets" / fallback


class _SafeRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler resilient to transient Windows file-lock errors during rollover."""

    def doRollover(self) -> None:
        try:
            super().doRollover()
        except (PermissionError, OSError):
            pass


def configure_logging(base_dir: Path, level_name: str = "INFO") -> None:
    log_dir = base_dir / "data"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "ramrevive.log"

    level = getattr(logging, level_name.upper(), logging.INFO)
    handlers: list[logging.Handler] = []
    try:
        handlers.append(
            _SafeRotatingFileHandler(
                log_file, maxBytes=1_048_576, backupCount=3, encoding="utf-8"
            )
        )
    except OSError:
        pass
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


def build_splash_screen(icon_path: Path):
    """Build a crisp HiDPI near-black QSplashScreen displaying the RamRevive brand icon."""
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPen, QPixmap
    from PySide6.QtWidgets import QApplication, QSplashScreen

    app = QApplication.instance()
    dpr = 1.0
    if app is not None:
        try:
            screen = app.primaryScreen()
            dpr = max(1.0, float(screen.devicePixelRatio() if screen is not None else app.devicePixelRatio()))
        except Exception:
            dpr = 1.0

    width, height = 440, 260
    pixmap = QPixmap(max(1, int(round(width * dpr))), max(1, int(round(height * dpr))))
    pixmap.setDevicePixelRatio(dpr)
    pixmap.fill(QColor("#000000"))

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)

    grad = QLinearGradient(0, 0, 0, height)
    grad.setColorAt(0.0, QColor("#121212"))
    grad.setColorAt(1.0, QColor("#000000"))
    painter.fillRect(0, 0, width, height, grad)

    # Top accent bar + subtle frame border
    painter.fillRect(0, 0, width, 3, QColor("#00A8FF"))
    painter.setPen(QPen(QColor("#242424"), 1))
    painter.drawRect(0, 0, width - 1, height - 1)

    if icon_path.exists():
        target_size = 96
        phys_logo = max(1, int(round(target_size * dpr)))
        raw_logo = QPixmap(str(icon_path))
        if raw_logo.isNull():
            raw_logo = QIcon(str(icon_path)).pixmap(phys_logo, phys_logo)
        if not raw_logo.isNull():
            logo = raw_logo.scaled(
                phys_logo,
                phys_logo,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            painter.drawPixmap(QRectF((width - target_size) / 2.0, 26.0, target_size, target_size), logo, QRectF(logo.rect()))

    painter.setPen(QColor("#FFFFFF"))
    painter.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
    painter.drawText(0, 136, width, 34, Qt.AlignmentFlag.AlignCenter, "RamRevive")

    painter.setPen(QColor("#B3B3B3"))
    painter.setFont(QFont("Segoe UI", 9))
    painter.drawText(
        0,
        170,
        width,
        22,
        Qt.AlignmentFlag.AlignCenter,
        "Smarter Memory. Faster Performance.",
    )
    painter.end()

    splash = QSplashScreen(
        pixmap,
        Qt.WindowType.SplashScreen
        | Qt.WindowType.FramelessWindowHint
        | Qt.WindowType.WindowStaysOnTopHint,
    )
    splash.showMessage(
        "Initializing memory engine...\n",
        Qt.AlignmentFlag.AlignBottom | Qt.AlignmentFlag.AlignHCenter,
        QColor("#00A8FF"),
    )
    return splash


def main() -> int:
    base_dir = resolve_base_dir()
    resource_dir = resolve_resource_dir()
    writable_dir = resolve_writable_dir(base_dir)
    configure_logging(writable_dir)
    logger = logging.getLogger("ramrevive.main")

    if sys.platform == "win32":
        from core.windows_api import is_msix_packaged

        if not is_msix_packaged():
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("RamRevive.App.1.2.6")
            except Exception:
                pass
    else:
        logger.warning("RamRevive is designed for Windows 10/11; running in limited mode.")

    try:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QColor, QIcon
        from PySide6.QtNetwork import QLocalServer, QLocalSocket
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

    # Single-instance activation: if RamRevive is already running in tray, focus it instead of
    # launching a second competing process against the SQLite DB and log files.
    mutex_handle = None
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            mutex_handle = kernel32.CreateMutexW(None, False, "Local\\RamRevive_SingleInstance_Mutex")
            if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
                deadline = time.monotonic() + 1.2
                while time.monotonic() < deadline:
                    sock = QLocalSocket()
                    sock.connectToServer("RamRevive_SingleInstance_IPC")
                    if sock.waitForConnected(200):
                        sock.write(b"SHOW")
                        sock.waitForBytesWritten(300)
                        sock.disconnectFromServer()
                        if mutex_handle:
                            kernel32.CloseHandle(mutex_handle)
                        return 0
                    time.sleep(0.05)
        except Exception:
            pass

    taskbar_icon_path = resolve_icon_file(resource_dir, "taskbar.ico", fallback="icon.ico")
    splash_icon_path = resolve_icon_file(resource_dir, "icon.ico", fallback="taskbar.ico")
    if taskbar_icon_path.exists():
        app.setWindowIcon(QIcon(str(taskbar_icon_path)))

    splash = build_splash_screen(splash_icon_path)
    splash.show()
    app.processEvents()
    splash_started = time.monotonic()

    window = RamReviveMainWindow(base_dir=writable_dir, resource_dir=resource_dir)
    ipc_server = QLocalServer(window)
    QLocalServer.removeServer("RamRevive_SingleInstance_IPC")
    if ipc_server.listen("RamRevive_SingleInstance_IPC"):
        def _on_ipc_conn() -> None:
            client = ipc_server.nextPendingConnection()
            if client is not None:
                client.readAll()
                client.close()
                client.deleteLater()
            window._restore_from_tray()

        ipc_server.newConnection.connect(_on_ipc_conn)

    splash.showMessage(
        "Loading live metrics...\n",
        Qt.AlignmentFlag.AlignBottom | Qt.AlignmentFlag.AlignHCenter,
        QColor("#00A8FF"),
    )
    app.processEvents()

    # Keep splash briefly visible (~650 ms total) so launch feels deliberate without delay
    while (time.monotonic() - splash_started) < 0.65:
        time.sleep(0.025)
        app.processEvents()

    window.show()
    splash.finish(window)
    rc = app.exec()
    if mutex_handle and sys.platform == "win32":
        try:
            ctypes.windll.kernel32.CloseHandle(mutex_handle)
        except Exception:
            pass
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
