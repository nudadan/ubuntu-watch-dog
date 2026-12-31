"""Autostart, desktop launcher, icon installation, and systemd boot helpers for WatchDog."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable

from gi.repository import GLib

APP_ID = "id.watchdog.Firewall"
AUTOSTART_FILENAME = "watchdog-ui.desktop"
SYSTEMD_UNIT = "watchdogd.service"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def get_bundled_icon_path() -> Path:
    return (
        Path(__file__).resolve().parent
        / "assets"
        / "hicolor"
        / "scalable"
        / "apps"
        / f"{APP_ID}.svg"
    )


def get_icon_theme_dir() -> Path:
    return Path(__file__).resolve().parent / "assets"


def _resolve_ui_exec_command() -> str:
    """Return the best command to launch WatchDog UI cleanly on login or from App Launcher."""
    system_bin = Path("/usr/local/bin/watchdog-ui")
    if system_bin.is_file() and os.access(system_bin, os.X_OK):
        return str(system_bin)
    repo_script = _repo_root() / "scripts" / "run-ui.sh"
    if repo_script.is_file():
        return str(repo_script)
    return "watchdog-ui"


def _ui_prefs_path() -> Path:
    return Path.home() / ".config" / "watchdog" / "ui.json"


def load_ui_prefs() -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "close_to_tray": True,
        "start_minimized_on_login": True,
    }
    path = _ui_prefs_path()
    if not path.is_file():
        return defaults
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            defaults.update(data)
    except (OSError, json.JSONDecodeError):
        pass
    return defaults


def save_ui_prefs(prefs: dict[str, Any]) -> None:
    path = _ui_prefs_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(prefs, indent=2), encoding="utf-8")
    except OSError:
        pass


def _desktop_entry_content(is_autostart: bool = False, start_minimized: bool = False) -> str:
    exec_cmd = _resolve_ui_exec_command()
    if is_autostart and start_minimized:
        exec_cmd = f"{exec_cmd} --minimized"
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.0",
        "Name=WatchDog Firewall",
        "GenericName=Application Firewall",
        "Comment=Monitor trafik jaringan (IN/OUT) dan konfirmasi interaktif Allow/Deny",
        f"Exec={exec_cmd}",
        f"Icon={APP_ID}",
        "Terminal=false",
        "Categories=System;Security;Network;",
        "Keywords=firewall;network;snitch;monitor;security;watchdog;",
        f"StartupWMClass={APP_ID}",
        "StartupNotify=true",
    ]
    if is_autostart:
        lines.extend(
            [
                "X-GNOME-Autostart-enabled=true",
                "X-GNOME-Autostart-Delay=3",
            ]
        )
    return "\n".join(lines) + "\n"


def ensure_user_desktop_and_icon() -> tuple[bool, str]:
    """Install user-level icon and .desktop launcher so GNOME Dock & App Menu show the WatchDog icon."""
    try:
        icon_src = get_bundled_icon_path()
        if icon_src.is_file():
            user_icon_dir = Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps"
            user_icon_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(icon_src, user_icon_dir / f"{APP_ID}.svg")
            shutil.copy2(icon_src, user_icon_dir / "watchdog.svg")

            # Refresh user icon cache if gtk-update-icon-cache is available
            cache_bin = shutil.which("gtk-update-icon-cache")
            if cache_bin:
                subprocess.run(
                    [cache_bin, "-f", "-t", str(Path.home() / ".local" / "share" / "icons" / "hicolor")],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )

        user_apps_dir = Path.home() / ".local" / "share" / "applications"
        user_apps_dir.mkdir(parents=True, exist_ok=True)
        desktop_path = user_apps_dir / f"{APP_ID}.desktop"
        desktop_path.write_text(_desktop_entry_content(is_autostart=False), encoding="utf-8")
        return True, f"Ikon & pintasan aplikasi diperbarui ({desktop_path})"
    except OSError as exc:
        return False, f"Gagal memasang ikon/desktop entry: {exc}"


def autostart_desktop_path() -> Path:
    return Path.home() / ".config" / "autostart" / AUTOSTART_FILENAME


def is_ui_autostart_enabled() -> bool:
    path = autostart_desktop_path()
    if not path.is_file():
        return False
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return False
    for line in content.splitlines():
        if line.strip().lower() == "x-gnome-autostart-enabled=false":
            return False
        if line.strip().lower() == "hidden=true":
            return False
    return True


def set_ui_autostart(enabled: bool, start_minimized: bool | None = None) -> tuple[bool, str]:
    """Enable or disable automatic launch of WatchDog UI when the user logs in."""
    path = autostart_desktop_path()
    if start_minimized is None:
        start_minimized = bool(load_ui_prefs().get("start_minimized_on_login", True))
    try:
        if enabled:
            ensure_user_desktop_and_icon()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                _desktop_entry_content(is_autostart=True, start_minimized=start_minimized),
                encoding="utf-8",
            )
            mode_note = " (tersembunyi di Systray)" if start_minimized else ""
            return True, f"WatchDog UI akan otomatis berjalan saat login{mode_note}"
        else:
            if path.exists():
                path.unlink()
            return True, "Autostart WatchDog UI saat login dinonaktifkan"
    except OSError as exc:
        return False, f"Gagal mengubah autostart UI: {exc}"


def get_daemon_boot_status() -> dict[str, bool]:
    """Check whether watchdogd.service is installed, enabled at boot, and currently active."""
    unit_file = Path("/etc/systemd/system") / SYSTEMD_UNIT
    installed = unit_file.is_file()
    enabled = False
    active = False

    if shutil.which("systemctl"):
        r_en = subprocess.run(
            ["systemctl", "is-enabled", SYSTEMD_UNIT],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        enabled = r_en.returncode == 0 and r_en.stdout.strip() == "enabled"

        r_act = subprocess.run(
            ["systemctl", "is-active", SYSTEMD_UNIT],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        active = r_act.returncode == 0 and r_act.stdout.strip() == "active"

    return {
        "installed": installed,
        "enabled": enabled,
        "active": active,
    }


def toggle_daemon_boot_async(
    enable: bool,
    on_done: Callable[[bool, str], None],
) -> None:
    """Install/enable or disable watchdogd.service at PC boot via pkexec in a background thread."""

    def _worker() -> None:
        pkexec = shutil.which("pkexec")
        if not pkexec:
            GLib.idle_add(
                on_done,
                False,
                "pkexec tidak tersedia. Jalankan 'sudo ./scripts/install-system.sh --enable-boot' di terminal.",
            )
            return

        installer = _repo_root() / "scripts" / "install-system.sh"
        if enable:
            if installer.is_file():
                cmd = [pkexec, str(installer), "--enable-boot"]
            else:
                cmd = [pkexec, "systemctl", "enable", "--now", SYSTEMD_UNIT]
        else:
            cmd = [pkexec, "systemctl", "disable", "--now", SYSTEMD_UNIT]

        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                msg = (
                    "Daemon WatchDog diaktifkan otomatis saat PC dinyalakan (systemd)!"
                    if enable
                    else "Autostart daemon WatchDog saat boot dinonaktifkan."
                )
                GLib.idle_add(on_done, True, msg)
            else:
                err = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()
                if "dismissed" in err.lower() or proc.returncode in (126, 127):
                    err = "Autentikasi administrator dibatalkan."
                GLib.idle_add(on_done, False, err)
        except OSError as exc:
            GLib.idle_add(on_done, False, f"Gagal menjalankan pkexec: {exc}")

    threading.Thread(target=_worker, name="watchdog-systemd-toggle", daemon=True).start()
