"""Adw.Application entry point for WatchDog GUI."""

from __future__ import annotations

import argparse
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, Gtk  # noqa: E402

from .autostart import APP_ID, ensure_user_desktop_and_icon, get_icon_theme_dir  # noqa: E402
from .main_window import WatchDogWindow  # noqa: E402
from .styles import install_css  # noqa: E402


class WatchDogApp(Adw.Application):
    def __init__(self, socket_path: str, start_minimized: bool = False) -> None:
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )
        self._socket_path = socket_path
        self._start_minimized = start_minimized
        self._win: WatchDogWindow | None = None
        self._holding = False

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        install_css()

        # Keep application alive even when main dashboard is hidden to Systray
        self.hold()
        self._holding = True

        # Register bundled WatchDog icon theme & ensure user desktop/icon entry exists
        display = Gdk.Display.get_default()
        if display is not None:
            icon_theme = Gtk.IconTheme.get_for_display(display)
            icon_theme.add_search_path(str(get_icon_theme_dir()))
        Gtk.Window.set_default_icon_name(APP_ID)
        ensure_user_desktop_and_icon()

    def do_activate(self) -> None:
        if self._win is None:
            self._win = WatchDogWindow(self, self._socket_path)
            self._win.set_icon_name(APP_ID)
            if self._start_minimized:
                self._win.set_visible(False)
                return
        self._win.present()

    def quit_completely(self) -> None:
        if self._holding:
            self._holding = False
            self.release()
        self.quit()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="watchdog-ui",
        description="WatchDog Native GTK4/Libadwaita Firewall Dashboard & Alert UI",
    )
    parser.add_argument(
        "--socket",
        default="/run/watchdog/watchdog.sock",
        help="Path ke Unix socket daemon watchdogd (default: /run/watchdog/watchdog.sock)",
    )
    parser.add_argument(
        "--minimized",
        "--tray",
        action="store_true",
        dest="minimized",
        help="Jalankan WatchDog tersembunyi langsung di Systray (taskbar pojok kanan atas)",
    )
    args, remaining = parser.parse_known_args(argv)

    app = WatchDogApp(socket_path=args.socket, start_minimized=args.minimized)
    return app.run([sys.argv[0], *remaining])
