"""Central safety engine protecting critical Windows, security, and unknown processes."""

from __future__ import annotations

import os
from dataclasses import dataclass

CORE_SHELL_HOST_NAMES = {
    "textinputhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "lockapp.exe",
    "pickerhost.exe",
    "creddialoghost.exe",
    "crossdeviceresume.exe",
    "appactions.exe",
    "shellhost.exe",
    "shellappruntime.exe",
    "logonui.exe",
}

# Built-in Windows library/media/video/photo players, user accessories, and external media apps
# that are user-controllable even when packaged under WindowsApps / Windows Media Player / System32.
USER_MEDIA_AND_ACCESSORY_APPS = {
    "mediaplayer.exe",
    "microsoft.media.player.exe",
    "video.ui.exe",
    "zunevideo.exe",
    "zunemusic.exe",
    "wmplayer.exe",
    "photos.exe",
    "microsoft.photos.exe",
    "photosapp.exe",
    "soundrecorder.exe",
    "sndrec.exe",
    "voicerecorder.exe",
    "windowscamera.exe",
    "camera.exe",
    "clipchamp.exe",
    "calculatorapp.exe",
    "calc.exe",
    "notepad.exe",
    "mspaint.exe",
    "paint.exe",
    "snippingtool.exe",
    "screensketch.exe",
    "systemsettings.exe",
    "vlc.exe",
    "mpv.exe",
    "potplayer.exe",
    "potplayermini64.exe",
    "mpc-hc64.exe",
    "mpc-hc.exe",
    "kmplayer.exe",
    "gom.exe",
    "kodi.exe",
    "plex.exe",
    "spotify.exe",
    "itunes.exe",
    "foobar2000.exe",
    "musicbee.exe",
}

CRITICAL_SYSTEM_NAMES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "explorer.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "conhost.exe",
    "dllhost.exe",
    "spoolsv.exe",
    "lsaiso.exe",
    "secure system",
    "applicationframehost.exe",
    *CORE_SHELL_HOST_NAMES,
}

SECURITY_PROCESS_NAMES = {
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "mpcmdrun.exe",
    "mpdefendercoreservice.exe",
    "csfalconservice.exe",
    "csfalconcontainer.exe",
    "sentinelagent.exe",
    "sentinelservicehost.exe",
    "bdagent.exe",
    "vsserv.exe",
    "avp.exe",
    "avpui.exe",
    "ekrn.exe",
    "egui.exe",
    "mbamservice.exe",
    "mbamtray.exe",
    "mcshield.exe",
    "nortonsecurity.exe",
    "sophoshealth.exe",
    "savservice.exe",
}

SECURITY_PUBLISHER_KEYWORDS = (
    "windows defender",
    "crowdstrike",
    "sentinelone",
    "bitdefender",
    "kaspersky",
    "eset",
    "malwarebytes",
    "sophos",
    "mcafee",
    "norton",
    "symantec",
    "trend micro",
)


@dataclass(frozen=True, slots=True)
class SafetyAssessment:
    """Multi-factor safety decision for a process or grouped application."""

    safe_for_trim: bool
    safe_for_close: bool
    safe_for_bulk_close: bool
    is_protected: bool
    safety_label: str  # "Safe (User App)" | "Caution (Background)" | "Protected" | "Restricted"
    reason: str


class SafetyEngine:
    """
    Evaluates processes using multiple signals (PID, protected list, Windows service
    association, security software signatures, executable path, and classification).
    """

    def __init__(self, protected_processes: list[str] | None = None) -> None:
        self._own_pid = os.getpid()
        self._custom_protected = {
            p.strip().lower() for p in (protected_processes or []) if p.strip()
        }
        self._protected_names = set(CRITICAL_SYSTEM_NAMES) | self._custom_protected

    def update_protected_list(self, protected_processes: list[str]) -> None:
        self._custom_protected = {
            p.strip().lower() for p in protected_processes if p.strip()
        }
        self._protected_names = set(CRITICAL_SYSTEM_NAMES) | self._custom_protected

    def is_security_process(self, name: str, exe_path: str = "", publisher: str = "") -> bool:
        name_l = (name or "").strip().lower()
        if name_l in SECURITY_PROCESS_NAMES:
            return True
        exe_l = (exe_path or "").lower()
        pub_l = (publisher or "").lower()
        if r"\windows defender" in exe_l:
            return True
        if any(kw in pub_l for kw in SECURITY_PUBLISHER_KEYWORDS):
            return True
        return False

    def is_core_protected(
        self,
        pid: int,
        name: str,
        exe_path: str = "",
        publisher: str = "",
        is_service: bool = False,
    ) -> bool:
        if pid <= 4 or pid == self._own_pid:
            return True
        name_l = (name or "").strip().lower()
        if name_l == "ramrevive.exe":
            return True
        if name_l in self._protected_names:
            return True
        if self.is_security_process(name, exe_path, publisher):
            return True
        if is_service:
            return True
        if name_l in USER_MEDIA_AND_ACCESSORY_APPS:
            return False
        if exe_path:
            exe_l = exe_path.lower()
            critical_prefixes = (
                r"c:\windows\system32\csrss",
                r"c:\windows\system32\lsass",
                r"c:\windows\system32\services",
                r"c:\windows\system32\wininit",
                r"c:\windows\system32\winlogon",
                r"c:\windows\system32\dwm",
                r"c:\windows\system32\smss",
                r"c:\windows\system32\svchost",
            )
            if exe_l.startswith(critical_prefixes):
                return True
        return False

    def assess(
        self,
        pid: int,
        name: str,
        classification: str,
        exe_path: str = "",
        publisher: str = "",
        is_service: bool = False,
    ) -> SafetyAssessment:
        name_l = (name or "").strip().lower()
        if pid == self._own_pid or name_l == "ramrevive.exe":
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=False,
                safe_for_bulk_close=False,
                is_protected=True,
                safety_label="Protected (Self)",
                reason="RamRevive excludes its own process from trimming and termination.",
            )

        if pid <= 4 or name_l in self._protected_names:
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=False,
                safe_for_bulk_close=False,
                is_protected=True,
                safety_label="Protected (System)",
                reason="Critical Windows core process protected from trimming and termination.",
            )

        if self.is_security_process(name, exe_path, publisher) or classification == "Security Application":
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=False,
                safe_for_bulk_close=False,
                is_protected=True,
                safety_label="Protected (Security)",
                reason="Active security/antivirus software must not be terminated or throttled.",
            )

        if is_service or classification == "Windows Service":
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=False,
                safe_for_bulk_close=False,
                is_protected=True,
                safety_label="Protected (Service)",
                reason="Windows service host excluded from process termination.",
            )

        if classification == "Windows System":
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=False,
                safe_for_bulk_close=False,
                is_protected=True,
                safety_label="Protected (OS)",
                reason="Windows system component excluded to preserve OS stability.",
            )

        if classification == "Unknown":
            return SafetyAssessment(
                safe_for_trim=False,
                safe_for_close=True,
                safe_for_bulk_close=False,
                is_protected=False,
                safety_label="Unrecognized (Manual Only)",
                reason="Unrecognized process skipped from automatic actions; review manually if needed.",
            )

        if classification in ("Background User Application", "Startup Application"):
            return SafetyAssessment(
                safe_for_trim=True,
                safe_for_close=True,
                safe_for_bulk_close=True,
                is_protected=False,
                safety_label="Eligible (Background)",
                reason="Background app safe to clean memory or close.",
            )

        # User Application
        return SafetyAssessment(
            safe_for_trim=True,
            safe_for_close=True,
            safe_for_bulk_close=True,
            is_protected=False,
            safety_label="Eligible (User App)",
            reason="Open app safe to clean memory or close.",
        )
