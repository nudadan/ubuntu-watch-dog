"""Main WatchDog Dashboard Window (GTK4 / Libadwaita)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from gi.repository import Adw, Gio, GLib, Gtk, Pango

from .autostart import (
    APP_ID,
    ensure_user_desktop_and_icon,
    get_bundled_icon_path,
    get_daemon_boot_status,
    is_ui_autostart_enabled,
    load_ui_prefs,
    save_ui_prefs,
    set_ui_autostart,
    toggle_daemon_boot_async,
)
from .event_details import EventDetailsView, format_risk_label
from .ipc_client import WatchDogClient
from .prompt_dialog import PromptWindow
from .tray import WatchDogTray


def _fmt_ts(ts: int) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%H:%M:%S  %d/%m")
    except Exception:
        return str(ts)


def _fmt_uptime(secs: int) -> str:
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}j {m}m {s}d"
    if m:
        return f"{m}m {s}d"
    return f"{s}d"


class WatchDogWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, socket_path: str) -> None:
        super().__init__(application=app)
        self.set_title("WatchDog — Firewall & Monitor Trafik Jaringan")
        self.set_default_size(1160, 760)

        self._app = app
        self._socket_path = socket_path
        self._config: dict[str, Any] = {}
        self._stats: dict[str, Any] = {}
        self._events: list[dict[str, Any]] = []
        self._rules: list[dict[str, Any]] = []
        self._apps: list[dict[str, Any]] = []
        self._daemon_version = "—"
        self._updating_controls = False
        self._open_inspectors: dict[str, EventDetailsView] = {}
        self._ui_prefs = load_ui_prefs()
        self._force_quit = False
        self._events_dirty = False
        self._displayed_event_rows = 0
        self._has_empty_event_row = False

        self._prompt_window = PromptWindow(
            app,
            on_decision=self._handle_prompt_decision,
            on_extend=self._handle_prompt_extend,
            on_pause=self._handle_prompt_pause,
            on_reanalyze_ai=self._handle_reanalyze_ai,
        )
        self._client = WatchDogClient(
            socket_path=socket_path,
            on_message=self._on_server_message,
            on_connection_changed=self._on_connection_changed,
        )
        self._tray = WatchDogTray(
            on_toggle_window=self._toggle_window_visibility,
            on_set_mode=self._set_mode_from_tray,
            on_quit=self._quit_from_tray,
            is_window_visible=self.get_visible,
        )

        self._build_ui()
        self.connect("close-request", self._on_close_request)
        self._tray.start()
        self._client.start()

    def _toggle_window_visibility(self) -> None:
        if self.get_visible():
            self.set_visible(False)
        else:
            self.set_visible(True)
            if self._events_dirty:
                self._events_dirty = False
                self._render_events_list()
            self.present()
        self._tray.notify_menu_updated()

    def _hide_to_tray(self) -> None:
        self.set_visible(False)
        self._tray.notify_menu_updated()

    def _set_mode_from_tray(self, mode: str) -> None:
        if self._client.connected:
            self._client.set_mode(mode)

    def _quit_from_tray(self) -> None:
        self._force_quit = True
        self._tray.stop()
        self._client.stop()
        self._prompt_window.destroy()
        self.destroy()
        if hasattr(self._app, "quit_completely"):
            self._app.quit_completely()  # type: ignore[attr-defined]
        else:
            self._app.quit()

    def _on_close_request(self, *_args: Any) -> bool:
        # When close_to_tray is enabled (default) and tray is available, hide to Systray instead of exiting!
        if not self._force_quit and self._ui_prefs.get("close_to_tray", True):
            self._hide_to_tray()
            return True  # Prevent destroy; stay alive in top-right Systray
        self._tray.stop()
        self._client.stop()
        self._prompt_window.destroy()
        if hasattr(self._app, "quit_completely"):
            self._app.quit_completely()  # type: ignore[attr-defined]
        return False

    # ------------------------------------------------------------------ UI Build

    def _build_ui(self) -> None:
        self._toast_overlay = Adw.ToastOverlay()
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        # --- HeaderBar ---
        header = Adw.HeaderBar()

        # Left: WatchDog App Icon + Connection status pill + Switch to Live button
        left_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)

        icon_path = get_bundled_icon_path()
        if icon_path.is_file():
            app_icon = Gtk.Image.new_from_file(str(icon_path))
        else:
            app_icon = Gtk.Image.new_from_icon_name(APP_ID)
        app_icon.set_pixel_size(24)
        app_icon.set_tooltip_text("WatchDog Application Firewall")
        left_box.append(app_icon)

        self._conn_badge = Gtk.Label(label="Menghubungkan...")
        self._conn_badge.add_css_class("pill-badge")
        self._conn_badge.add_css_class("status-offline")
        left_box.append(self._conn_badge)

        self._live_btn = Gtk.Button()
        live_btn_content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        live_btn_content.append(Gtk.Image.new_from_icon_name("security-high-symbolic"))
        live_btn_content.append(Gtk.Label(label="Mode Live"))
        self._live_btn.set_child(live_btn_content)
        self._live_btn.add_css_class("live-btn")
        self._live_btn.set_tooltip_text(
            "Aktifkan intersepsi trafik IN/OUT nyata (meminta izin root via pkexec)"
        )
        self._live_btn.connect("clicked", lambda *_: self._activate_live_mode())
        left_box.append(self._live_btn)

        header.pack_start(left_box)

        # Center: ViewSwitcher
        self._view_stack = Adw.ViewStack()
        self._view_switcher = Adw.ViewSwitcher()
        self._view_switcher.set_stack(self._view_stack)
        self._view_switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(self._view_switcher)

        # Right: Mode dropdown + Play / Test Alert menu
        self._mode_keys = ["auto_pilot", "smart_guard", "interactive", "monitor", "paused"]
        self._mode_dropdown = Gtk.DropDown.new_from_strings(
            [
                "Auto-Pilot (Cerdas)",
                "Smart Guard (Seimbang)",
                "Interaktif Penuh (Ketat)",
                "Monitor (Audit)",
                "Jeda (Paused)",
            ]
        )
        self._mode_dropdown.set_tooltip_text("Mode Operasi Firewall WatchDog")
        self._mode_dropdown.connect("notify::selected", self._on_mode_dropdown_changed)
        header.pack_end(self._mode_dropdown)

        sim_menu = Gio.Menu()
        sim_menu.append("⛔  Simulasi: Botnet C2 (Threat Intel)", "win.sim_threat")
        sim_menu.append("▶  Simulasi: Binary Mencurigakan (/tmp)", "win.sim_suspicious")
        sim_menu.append("▶  Simulasi: Koneksi Masuk SSH (Inbound)", "win.sim_inbound")
        sim_menu.append("▶  Simulasi: Firefox HTTPS ke GitHub", "win.sim_legit")

        sim_btn = Gtk.MenuButton()
        sim_btn_content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        sim_btn_content.append(Gtk.Image.new_from_icon_name("media-playback-start-symbolic"))
        sim_btn_content.append(Gtk.Label(label="Uji Alert"))
        sim_btn.set_child(sim_btn_content)
        sim_btn.set_tooltip_text("Uji Popup Alert, Threat Intel & AI Risk Analyst")
        sim_btn.set_menu_model(sim_menu)
        header.pack_end(sim_btn)

        hide_btn = Gtk.Button(icon_name="go-bottom-symbolic")
        hide_btn.set_tooltip_text("Sembunyikan ke Systray (taskbar pojok kanan atas)")
        hide_btn.connect("clicked", lambda *_: self._hide_to_tray())
        header.pack_end(hide_btn)

        self._register_actions()
        root.append(header)

        # Simulation Quick-Action Bar (visible when connected to a simulation daemon)
        self._sim_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._sim_bar.add_css_class("sim-bar")
        self._sim_bar.set_visible(False)

        sim_info = Gtk.Label(
            label="Mode Simulasi aktif. Uji deteksi:",
            xalign=0,
        )
        sim_info.set_hexpand(True)
        sim_info.add_css_class("caption-heading")
        self._sim_bar.append(sim_info)

        for lbl_txt, sc_key in [
            ("⛔ Botnet C2", "threat_c2"),
            ("▶ Binary /tmp", "suspicious"),
            ("▶ SSH Masuk", "inbound_ssh"),
            ("▶ Firefox HTTPS", "https_legit"),
        ]:
            b = Gtk.Button(label=lbl_txt)
            b.connect("clicked", lambda _b, s=sc_key: self._trigger_sim(s))
            self._sim_bar.append(b)

        go_live_inline = Gtk.Button(label="⚡ Beralih ke Mode Live")
        go_live_inline.add_css_class("live-btn")
        go_live_inline.connect("clicked", lambda *_: self._activate_live_mode())
        self._sim_bar.append(go_live_inline)

        root.append(self._sim_bar)

        # Disconnected warning banner
        self._offline_banner = Adw.Banner()
        self._offline_banner.set_title(
            f"Tidak terhubung ke daemon watchdogd ({self._socket_path}). Jalankan daemon dengan 'sudo ./scripts/run-live.sh' atau './scripts/run-demo.sh'."
        )
        self._offline_banner.set_revealed(True)
        root.append(self._offline_banner)

        # --- Pages ---
        traffic_page = self._build_traffic_page()
        rules_page = self._build_rules_page()
        apps_page = self._build_apps_page()
        settings_page = self._build_settings_page()

        p1 = self._view_stack.add_titled(traffic_page, "traffic", "Trafik")
        p1.set_icon_name("network-transmit-receive-symbolic")

        p2 = self._view_stack.add_titled(rules_page, "rules", "Aturan")
        p2.set_icon_name("security-high-symbolic")

        p3 = self._view_stack.add_titled(apps_page, "apps", "Aplikasi")
        p3.set_icon_name("application-x-executable-symbolic")

        p4 = self._view_stack.add_titled(settings_page, "settings", "Pengaturan")
        p4.set_icon_name("emblem-system-symbolic")

        self._view_stack.set_vexpand(True)
        self._view_stack.connect("notify::visible-child-name", self._on_tab_changed)
        root.append(self._view_stack)

        self._toast_overlay.set_child(root)
        self.set_content(self._toast_overlay)

    def _register_actions(self) -> None:
        for action_name, scenario in [
            ("sim_threat", "threat_c2"),
            ("sim_suspicious", "suspicious"),
            ("sim_inbound", "inbound_ssh"),
            ("sim_legit", "https_legit"),
        ]:
            act = Gio.SimpleAction.new(action_name, None)
            act.connect("activate", lambda _a, _p, sc=scenario: self._trigger_sim(sc))
            self.add_action(act)

    def _trigger_sim(self, scenario: str) -> None:
        if not self._client.connected:
            self._show_toast("Belum terhubung ke daemon watchdogd.")
            return
        self._client.simulate_event(scenario)

    def _find_watchdogd_binary(self) -> Optional[str]:
        repo_bin = Path(__file__).resolve().parents[2] / "watchdogd" / "target" / "release" / "watchdogd"
        candidates = [
            str(repo_bin),
            "/usr/local/bin/watchdogd",
            shutil.which("watchdogd") or "",
        ]
        for c in candidates:
            if c and os.path.isfile(c) and os.access(c, os.X_OK):
                return c
        return None

    def _activate_live_mode(self) -> None:
        live_sock = "/run/watchdog/watchdog.sock"

        # If live daemon socket already exists, switch directly
        if os.path.exists(live_sock):
            self._socket_path = live_sock
            self._diag_socket.set_subtitle(live_sock)
            self._client.switch_socket(live_sock)
            self._show_toast("Beralih ke daemon Mode Live (/run/watchdog/watchdog.sock)...")
            return

        daemon_bin = self._find_watchdogd_binary()
        if not daemon_bin:
            self._show_toast("Binary watchdogd tidak ditemukan. Jalankan './scripts/run-daemon.sh' di terminal.")
            return

        pkexec = shutil.which("pkexec")
        if not pkexec:
            self._show_toast("pkexec tidak tersedia. Jalankan 'sudo ./scripts/run-daemon.sh' di terminal.")
            return

        self._show_toast("Meminta izin administrator (pkexec) untuk menjalankan WatchDog Mode Live...")
        try:
            subprocess.Popen(
                [pkexec, daemon_bin, "--socket", live_sock, "--data-dir", "/var/lib/watchdog"],
                start_new_session=True,
            )
        except OSError as exc:
            self._show_toast(f"Gagal memulai daemon Live: {exc}")
            return

        self._socket_path = live_sock
        self._diag_socket.set_subtitle(live_sock)
        self._client.switch_socket(live_sock)

    def _show_toast(self, text: str) -> None:
        toast = Adw.Toast.new(text)
        toast.set_timeout(3)
        self._toast_overlay.add_toast(toast)

    # ------------------------------------------------------------------ Tab 1: Traffic

    def _build_traffic_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(14)
        box.set_margin_bottom(14)

        # KPI Cards row
        kpi_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        kpi_row.set_homogeneous(True)
        self._kpi_allowed = self._make_kpi_card("Diizinkan (Allow)", "0", "kpi-allow")
        self._kpi_denied = self._make_kpi_card("Ditolak (Deny)", "0", "kpi-deny")
        self._kpi_rules = self._make_kpi_card("Aturan Aktif", "0", "kpi-rules")
        self._kpi_pending = self._make_kpi_card("Menunggu Konfirmasi", "0", "kpi-pending")
        for card, _ in [self._kpi_allowed, self._kpi_denied, self._kpi_rules, self._kpi_pending]:
            kpi_row.append(card)
        box.append(kpi_row)

        # Filter bar
        filter_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)

        self._search_entry = Gtk.SearchEntry()
        self._search_entry.set_placeholder_text("Cari aplikasi, domain, IP, port, organisasi...")
        self._search_entry.set_hexpand(True)
        self._search_entry.connect("search-changed", lambda *_: self._refresh_events_query())
        filter_row.append(self._search_entry)

        self._dir_filter = Gtk.DropDown.new_from_strings(["Semua Arah", "Keluar (OUT)", "Masuk (IN)"])
        self._dir_filter.connect("notify::selected", lambda *_: self._refresh_events_query())
        filter_row.append(self._dir_filter)

        self._verdict_filter = Gtk.DropDown.new_from_strings(["Semua Status", "Allow", "Deny"])
        self._verdict_filter.connect("notify::selected", lambda *_: self._refresh_events_query())
        filter_row.append(self._verdict_filter)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        refresh_btn.set_tooltip_text("Muat Ulang Riwayat")
        refresh_btn.connect("clicked", lambda *_: self._refresh_events_query())
        filter_row.append(refresh_btn)

        clear_btn = Gtk.Button(icon_name="user-trash-symbolic")
        clear_btn.set_tooltip_text("Bersihkan Riwayat Trafik")
        clear_btn.connect("clicked", lambda *_: self._client.clear_events())
        filter_row.append(clear_btn)

        box.append(filter_row)

        # Scrollable Event List
        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self._events_list = Gtk.ListBox()
        self._events_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self._events_list.add_css_class("boxed-list")
        self._events_list.connect("row-activated", self._on_event_row_activated)
        scroll.set_child(self._events_list)
        box.append(scroll)

        hint = Gtk.Label(
            label="Klik salah satu baris koneksi untuk membuka forensik lengkap (asal proses, silsilah PPID, SHA-256, domain, GeoIP/ASN) dan membuat aturan cepat.",
            xalign=0,
        )
        hint.add_css_class("subtle-caption")
        box.append(hint)

        return box

    def _make_kpi_card(self, title: str, initial: str, accent_css: str) -> tuple[Gtk.Box, Gtk.Label]:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        card.add_css_class("kpi-card")
        lbl_title = Gtk.Label(label=title, xalign=0)
        lbl_title.add_css_class("kpi-label")
        lbl_val = Gtk.Label(label=initial, xalign=0)
        lbl_val.add_css_class("kpi-value")
        lbl_val.add_css_class(accent_css)
        card.append(lbl_title)
        card.append(lbl_val)
        return card, lbl_val

    def _refresh_events_query(self) -> None:
        if not self._client.connected:
            return
        search = self._search_entry.get_text().strip() or None
        dir_map = {0: None, 1: "outbound", 2: "inbound"}
        ver_map = {0: None, 1: "allow", 2: "deny"}
        direction = dir_map.get(self._dir_filter.get_selected())
        verdict = ver_map.get(self._verdict_filter.get_selected())
        self._client.get_events(limit=250, search=search, verdict=verdict, direction=direction)

    def _build_event_row(self, ev: dict[str, Any]) -> Gtk.ListBoxRow:
        row = Gtk.ListBoxRow()
        row._event_data = ev  # type: ignore[attr-defined]
        hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        hbox.add_css_class("event-row")

        # Time
        t_lbl = Gtk.Label(label=_fmt_ts(int(ev.get("timestamp", 0))), xalign=0)
        t_lbl.set_width_chars(14)
        t_lbl.add_css_class("subtle-caption")
        hbox.append(t_lbl)

        # Direction pill
        direction = ev.get("direction", "outbound")
        d_lbl = Gtk.Label(label="↓ IN" if direction == "inbound" else "↑ OUT")
        d_lbl.add_css_class("pill-badge")
        d_lbl.add_css_class("dir-inbound" if direction == "inbound" else "dir-outbound")
        d_lbl.set_valign(Gtk.Align.CENTER)
        hbox.append(d_lbl)

        # Verdict pill
        verdict = ev.get("verdict", "allow")
        v_lbl = Gtk.Label(label="ALLOW" if verdict == "allow" else "DENY")
        v_lbl.add_css_class("pill-badge")
        v_lbl.add_css_class("verdict-allow" if verdict == "allow" else "verdict-deny")
        v_lbl.set_valign(Gtk.Align.CENTER)
        hbox.append(v_lbl)

        # Threat Intel / Auto-Pilot tag pill
        ti = ev.get("threat_intel") or {}
        reason_str = str(ev.get("verdict_reason") or "")
        if ti.get("matched"):
            t_tag = Gtk.Label(label="⛔ THREAT")
            t_tag.add_css_class("pill-badge")
            t_tag.add_css_class("pill-threat")
            t_tag.set_valign(Gtk.Align.CENTER)
            hbox.append(t_tag)
        elif reason_str.startswith("auto_"):
            a_tag = Gtk.Label(label="AUTO")
            a_tag.add_css_class("pill-badge")
            a_tag.add_css_class("pill-auto")
            a_tag.set_valign(Gtk.Align.CENTER)
            hbox.append(a_tag)

        # Risk pill
        risk_lvl = ev.get("risk_level", "low")
        _, risk_css = format_risk_label(risk_lvl)
        r_lbl = Gtk.Label(label=risk_lvl.upper())
        r_lbl.add_css_class("pill-badge")
        r_lbl.add_css_class(risk_css)
        r_lbl.set_valign(Gtk.Align.CENTER)
        hbox.append(r_lbl)

        # Main info column: Process -> Destination
        proc = ev.get("process") or {}
        geo = ev.get("geo") or {}
        app_name = proc.get("name") or "unknown"
        pid = proc.get("pid")
        remote_ip = ev.get("src_ip") if direction == "inbound" else ev.get("dst_ip")
        host = ev.get("hostname") or remote_ip
        port = ev.get("dst_port", 0)
        svc = ev.get("service_name")
        port_str = f"{port}/{svc}" if svc else str(port)

        info_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        info_col.set_hexpand(True)

        top_text = f"{app_name}" + (f" (PID {pid})" if pid is not None else "")
        if direction == "inbound":
            top_text = f"{host}  →  {top_text} :{port_str}"
        else:
            top_text = f"{top_text}  →  {host}:{port_str}"

        top_lbl = Gtk.Label(label=top_text, xalign=0)
        top_lbl.add_css_class("heading")
        top_lbl.set_ellipsize(Pango.EllipsizeMode.END)
        info_col.append(top_lbl)

        sub_parts = []
        if proc.get("exe_path"):
            sub_parts.append(proc["exe_path"])
        if ev.get("hostname") and remote_ip:
            sub_parts.append(f"IP: {remote_ip}")
        loc_parts = [p for p in [geo.get("country_code"), geo.get("org") or geo.get("isp")] if p]
        if loc_parts:
            sub_parts.append(" • ".join(loc_parts))
        if ev.get("verdict_reason"):
            sub_parts.append(f"[{ev['verdict_reason']}]")

        sub_lbl = Gtk.Label(label="   |   ".join(sub_parts), xalign=0)
        sub_lbl.add_css_class("subtle-caption")
        sub_lbl.set_ellipsize(Pango.EllipsizeMode.END)
        info_col.append(sub_lbl)

        hbox.append(info_col)
        row.set_child(hbox)
        return row

    def _prepend_event_row(self, ev: dict[str, Any]) -> None:
        """O(1) incremental row insert — prevents GTK4 100% CPU freeze under burst traffic."""
        if self._has_empty_event_row:
            first = self._events_list.get_first_child()
            if first is not None:
                self._events_list.remove(first)
            self._has_empty_event_row = False
            self._displayed_event_rows = 0

        self._events_list.prepend(self._build_event_row(ev))
        self._displayed_event_rows += 1

        max_rows = 150
        while self._displayed_event_rows > max_rows:
            last = self._events_list.get_last_child()
            if last is None:
                break
            self._events_list.remove(last)
            self._displayed_event_rows -= 1

    def _render_events_list(self) -> None:
        child = self._events_list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._events_list.remove(child)
            child = nxt
        self._displayed_event_rows = 0
        self._has_empty_event_row = False

        if not self._events:
            empty = Adw.ActionRow()
            empty.set_use_markup(False)
            empty.set_title("Belum ada catatan trafik")
            empty.set_subtitle(
                "Trafik masuk & keluar akan tampil real-time di sini. Klik '▶ Uji Alert' untuk simulasi, atau klik 'Mode Live' untuk mengawasi jaringan PC ini."
            )
            self._events_list.append(empty)
            self._has_empty_event_row = True
            return

        for ev in self._events[:150]:
            self._events_list.append(self._build_event_row(ev))
            self._displayed_event_rows += 1

    def _on_event_row_activated(self, _listbox: Gtk.ListBox, row: Gtk.ListBoxRow) -> None:
        ev = getattr(row, "_event_data", None)
        if ev is None:
            return
        self._open_event_inspector(ev)

    def _open_event_inspector(self, ev: dict[str, Any]) -> None:
        win = Adw.Window(transient_for=self, modal=True)
        win.set_title("WatchDog — Detail Forensik Koneksi")
        win.set_default_size(840, 700)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        header = Adw.HeaderBar()
        header.set_title_widget(
            Adw.WindowTitle(
                title="Detail Koneksi & Forensik",
                subtitle=f"Waktu: {_fmt_ts(int(ev.get('timestamp', 0)))}  •  Keputusan: {str(ev.get('verdict', '')).upper()}",
            )
        )
        root.append(header)

        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        inner.set_margin_start(18)
        inner.set_margin_end(18)
        inner.set_margin_top(12)
        inner.set_margin_bottom(14)
        details_view = EventDetailsView(ev, on_reanalyze_ai=self._handle_reanalyze_ai)
        ev_id = str(ev.get("id") or "")
        if ev_id:
            self._open_inspectors[ev_id] = details_view
            win.connect("close-request", lambda *_a, eid=ev_id: self._open_inspectors.pop(eid, None) and False)
        inner.append(details_view)
        scroll.set_child(inner)
        root.append(scroll)

        # Quick rule creation footer
        root.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        footer.set_margin_start(18)
        footer.set_margin_end(18)
        footer.set_margin_top(10)
        footer.set_margin_bottom(12)
        footer.set_homogeneous(True)

        deny_btn = Gtk.Button(label="Buat Aturan Permanen: TOLAK (Deny)")
        deny_btn.add_css_class("deny-btn")
        deny_btn.connect("clicked", lambda *_: (self._create_quick_rule_from_event(ev, "deny"), win.close()))
        footer.append(deny_btn)

        allow_btn = Gtk.Button(label="Buat Aturan Permanen: IZINKAN (Allow)")
        allow_btn.add_css_class("allow-btn")
        allow_btn.connect("clicked", lambda *_: (self._create_quick_rule_from_event(ev, "allow"), win.close()))
        footer.append(allow_btn)

        root.append(footer)
        win.set_content(root)
        win.present()

    def _create_quick_rule_from_event(self, ev: dict[str, Any], action: str) -> None:
        proc = ev.get("process") or {}
        direction = ev.get("direction", "outbound")
        remote_ip = ev.get("src_ip") if direction == "inbound" else ev.get("dst_ip")
        target = ev.get("hostname") or remote_ip
        app_name = proc.get("name") or "unknown"
        exe_path = proc.get("exe_path") or None

        rule = {
            "id": str(uuid.uuid4()),
            "name": f"{'Allow' if action == 'allow' else 'Deny'} {app_name} → {target}:{ev.get('dst_port', 0)}",
            "enabled": True,
            "action": action,
            "duration": "always",
            "direction": direction,
            "scope": "app_host_port",
            "exe_path": exe_path,
            "process_name": None if exe_path else app_name,
            "dest_host": target,
            "dest_ip": None,
            "dest_port": int(ev.get("dst_port", 0)),
            "protocol": ev.get("protocol_name", "tcp"),
            "uid": None,
            "priority": 100,
            "created_at": int(time.time()),
            "hit_count": 0,
            "last_hit_at": None,
            "notes": "Dibuat cepat dari riwayat trafik",
        }
        self._client.upsert_rule(rule)
        self._show_toast(f"Aturan permanen dibuat: {rule['name']}")

    # ------------------------------------------------------------------ Tab 2: Rules

    def _build_rules_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(14)
        box.set_margin_bottom(14)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label="Aturan Firewall (Evaluasi Berdasarkan Prioritas & Spesifisitas)", xalign=0)
        title.add_css_class("heading")
        title.set_hexpand(True)
        toolbar.append(title)

        export_btn = Gtk.Button(label="Ekspor JSON")
        export_btn.connect("clicked", lambda *_: self._export_rules_json())
        toolbar.append(export_btn)

        add_btn = Gtk.Button(label="+ Tambah Aturan")
        add_btn.add_css_class("suggested-action")
        add_btn.connect("clicked", lambda *_: self._open_add_rule_dialog())
        toolbar.append(add_btn)
        box.append(toolbar)

        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self._rules_list = Gtk.ListBox()
        self._rules_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._rules_list.add_css_class("boxed-list")
        scroll.set_child(self._rules_list)
        box.append(scroll)
        return box

    def _render_rules_list(self) -> None:
        child = self._rules_list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._rules_list.remove(child)
            child = nxt

        if not self._rules:
            empty = Adw.ActionRow()
            empty.set_title("Belum ada aturan firewall")
            empty.set_subtitle("Aturan akan tersimpan otomatis saat Anda memilih Allow/Deny (Permanen atau Sampai Reboot), atau klik '+ Tambah Aturan'.")
            self._rules_list.append(empty)
            return

        for rule in self._rules:
            row = Adw.ActionRow()
            row.set_use_markup(False)
            row.set_title(rule.get("name") or rule.get("id", ""))

            parts = [
                f"Arah: {str(rule.get('direction', 'any')).upper()}",
                f"Durasi: {'Permanen' if rule.get('duration') == 'always' else 'Sampai Reboot'}",
                f"Hit: {rule.get('hit_count', 0)}",
            ]
            if rule.get("exe_path"):
                parts.append(f"App: {rule['exe_path']}")
            if rule.get("dest_host"):
                parts.append(f"Host: {rule['dest_host']}")
            if rule.get("dest_port") is not None:
                parts.append(f"Port: {rule['dest_port']}")
            row.set_subtitle("  •  ".join(parts))

            # Prefix badge
            action = rule.get("action", "deny")
            badge = Gtk.Label(label="ALLOW" if action == "allow" else "DENY")
            badge.add_css_class("pill-badge")
            badge.add_css_class("verdict-allow" if action == "allow" else "verdict-deny")
            badge.set_valign(Gtk.Align.CENTER)
            row.add_prefix(badge)

            # Toggle switch
            sw = Gtk.Switch()
            sw.set_active(bool(rule.get("enabled", True)))
            sw.set_valign(Gtk.Align.CENTER)
            rule_id = rule["id"]
            sw.connect("state-set", lambda _s, state, rid=rule_id: self._on_toggle_rule(rid, state))
            row.add_suffix(sw)

            # Delete button
            del_btn = Gtk.Button(icon_name="user-trash-symbolic")
            del_btn.add_css_class("flat")
            del_btn.set_valign(Gtk.Align.CENTER)
            del_btn.set_tooltip_text("Hapus aturan ini")
            del_btn.connect("clicked", lambda _b, rid=rule_id: self._client.delete_rule(rid))
            row.add_suffix(del_btn)

            self._rules_list.append(row)

    def _on_toggle_rule(self, rule_id: str, enabled: bool) -> bool:
        self._client.toggle_rule(rule_id, enabled)
        return False

    def _open_add_rule_dialog(self) -> None:
        win = Adw.Window(transient_for=self, modal=True)
        win.set_title("Tambah Aturan Firewall Manual")
        win.set_default_size(520, 560)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        header = Adw.HeaderBar()
        root.append(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content.set_margin_start(18)
        content.set_margin_end(18)
        content.set_margin_top(14)
        content.set_margin_bottom(16)

        group = Adw.PreferencesGroup()
        group.set_title("Parameter Aturan")
        group.set_description("Kosongkan kolom yang ingin berlaku untuk semua nilai (wildcard domain didukung, mis. *.tracker.com)")

        name_entry = Adw.EntryRow(title="Nama Aturan")
        group.add(name_entry)

        action_dd = Adw.ComboRow(title="Aksi")
        action_dd.set_model(Gtk.StringList.new(["Tolak (Deny)", "Izinkan (Allow)"]))
        group.add(action_dd)

        dir_dd = Adw.ComboRow(title="Arah Trafik")
        dir_dd.set_model(Gtk.StringList.new(["Keluar (Outbound)", "Masuk (Inbound)", "Keduanya (Any)"]))
        group.add(dir_dd)

        dur_dd = Adw.ComboRow(title="Durasi")
        dur_dd.set_model(Gtk.StringList.new(["Permanen (Always)", "Sampai Reboot (Sesi)"]))
        group.add(dur_dd)

        exe_entry = Adw.EntryRow(title="Path Executable (opsional, mis. /usr/bin/curl)")
        group.add(exe_entry)

        host_entry = Adw.EntryRow(title="Domain / IP Tujuan (opsional, mis. *.example.com)")
        group.add(host_entry)

        port_entry = Adw.EntryRow(title="Port Tujuan (opsional, mis. 443)")
        group.add(port_entry)

        proto_dd = Adw.ComboRow(title="Protokol")
        proto_dd.set_model(Gtk.StringList.new(["Semua", "TCP", "UDP", "ICMP"]))
        group.add(proto_dd)

        content.append(group)

        save_btn = Gtk.Button(label="Simpan Aturan")
        save_btn.add_css_class("suggested-action")

        def on_save(_btn: Gtk.Button) -> None:
            action = "deny" if action_dd.get_selected() == 0 else "allow"
            direction = ["outbound", "inbound", "any"][dir_dd.get_selected()]
            duration = "always" if dur_dd.get_selected() == 0 else "until_reboot"
            exe = exe_entry.get_text().strip() or None
            host = host_entry.get_text().strip() or None
            port_txt = port_entry.get_text().strip()
            port_val = int(port_txt) if port_txt.isdigit() else None
            proto_sel = proto_dd.get_selected()
            proto = [None, "tcp", "udp", "icmp"][proto_sel]

            rname = name_entry.get_text().strip()
            if not rname:
                rname = f"{action.upper()} {exe or '*'} → {host or '*'}:{port_val or '*'}"

            rule = {
                "id": str(uuid.uuid4()),
                "name": rname,
                "enabled": True,
                "action": action,
                "duration": duration,
                "direction": direction,
                "scope": "custom",
                "exe_path": exe,
                "process_name": None,
                "dest_host": host,
                "dest_ip": None,
                "dest_port": port_val,
                "protocol": proto,
                "uid": None,
                "priority": 120,
                "created_at": int(time.time()),
                "hit_count": 0,
                "last_hit_at": None,
                "notes": "Aturan manual",
            }
            self._client.upsert_rule(rule)
            self._show_toast(f"Aturan '{rname}' berhasil ditambahkan")
            win.close()

        save_btn.connect("clicked", on_save)
        content.append(save_btn)

        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_child(content)
        root.append(scroll)
        win.set_content(root)
        win.present()

    def _export_rules_json(self) -> None:
        export_path = "/tmp/watchdog-rules-export.json"
        try:
            with open(export_path, "w", encoding="utf-8") as f:
                json.dump(self._rules, f, indent=2, ensure_ascii=False)
            self._show_toast(f"Aturan diekspor ke {export_path}")
        except OSError as exc:
            self._show_toast(f"Gagal ekspor: {exc}")

    # ------------------------------------------------------------------ Tab 3: Apps

    def _build_apps_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(14)
        box.set_margin_bottom(14)

        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        lbl = Gtk.Label(label="Ringkasan Aktivitas per Aplikasi", xalign=0)
        lbl.add_css_class("heading")
        lbl.set_hexpand(True)
        bar.append(lbl)

        ref_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        ref_btn.connect("clicked", lambda *_: self._client.get_app_summary())
        bar.append(ref_btn)
        box.append(bar)

        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self._apps_list = Gtk.ListBox()
        self._apps_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._apps_list.add_css_class("boxed-list")
        scroll.set_child(self._apps_list)
        box.append(scroll)
        return box

    def _render_apps_list(self) -> None:
        child = self._apps_list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._apps_list.remove(child)
            child = nxt

        if not self._apps:
            empty = Adw.ActionRow()
            empty.set_title("Belum ada data aplikasi")
            empty.set_subtitle("Aplikasi yang melakukan koneksi jaringan akan diringkas otomatis di sini.")
            self._apps_list.append(empty)
            return

        for app in self._apps:
            row = Adw.ActionRow()
            row.set_use_markup(False)
            pname = app.get("process_name") or "unknown"
            exe = app.get("exe_path") or "(path tidak diketahui)"
            pkg = app.get("package_name")
            title_txt = f"{pname}" + (f"  [{pkg}]" if pkg else "")
            row.set_title(title_txt)
            row.set_subtitle(
                f"{exe}  •  Total: {app.get('total_connections', 0)}  (Allow: {app.get('allowed_count', 0)}, Deny: {app.get('denied_count', 0)})  •  Host unik: {app.get('unique_hosts', 0)}"
            )

            allow_btn = Gtk.Button(label="Izinkan")
            allow_btn.add_css_class("flat")
            allow_btn.set_valign(Gtk.Align.CENTER)
            allow_btn.connect(
                "clicked", lambda _b, a=app: self._create_app_rule(a, "allow")
            )
            row.add_suffix(allow_btn)

            deny_btn = Gtk.Button(label="Blokir")
            deny_btn.add_css_class("destructive-action")
            deny_btn.set_valign(Gtk.Align.CENTER)
            deny_btn.connect(
                "clicked", lambda _b, a=app: self._create_app_rule(a, "deny")
            )
            row.add_suffix(deny_btn)

            self._apps_list.append(row)

    def _create_app_rule(self, app: dict[str, Any], action: str) -> None:
        exe = app.get("exe_path") or None
        pname = app.get("process_name") or "unknown"
        rule = {
            "id": str(uuid.uuid4()),
            "name": f"{'Allow' if action == 'allow' else 'Deny'} {pname} (semua tujuan)",
            "enabled": True,
            "action": action,
            "duration": "always",
            "direction": "any",
            "scope": "app_only",
            "exe_path": exe,
            "process_name": None if exe else pname,
            "dest_host": None,
            "dest_ip": None,
            "dest_port": None,
            "protocol": None,
            "uid": None,
            "priority": 90,
            "created_at": int(time.time()),
            "hit_count": 0,
            "last_hit_at": None,
            "notes": "Aturan cepat dari tab Aplikasi",
        }
        self._client.upsert_rule(rule)
        self._show_toast(f"Aturan aplikasi dibuat: {rule['name']}")

    # ------------------------------------------------------------------ Tab 4: Settings

    def _build_settings_page(self) -> Gtk.Widget:
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        clamp = Adw.Clamp()
        clamp.set_maximum_size(760)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        box.set_margin_start(18)
        box.set_margin_end(18)
        box.set_margin_top(18)
        box.set_margin_bottom(24)

        # Startup & Autostart Group
        startup_grp = Adw.PreferencesGroup()
        startup_grp.set_title(GLib.markup_escape_text("Mulai Otomatis (Saat PC Dinyalakan / Login)"))
        startup_grp.set_description(
            "Aktifkan agar WatchDog langsung mengawasi trafik jaringan sejak PC menyala dan login desktop"
        )

        self._sw_ui_autostart = Adw.SwitchRow()
        self._sw_ui_autostart.set_use_markup(False)
        self._sw_ui_autostart.set_title("Jalankan WatchDog UI otomatis saat Login")
        self._sw_ui_autostart.set_subtitle(
            "Membuat entri XDG Autostart (~/.config/autostart/watchdog-ui.desktop)"
        )
        self._sw_ui_autostart.set_active(is_ui_autostart_enabled())
        self._sw_ui_autostart.connect("notify::active", self._on_ui_autostart_toggled)
        startup_grp.add(self._sw_ui_autostart)

        self._sw_close_to_tray = Adw.SwitchRow()
        self._sw_close_to_tray.set_use_markup(False)
        self._sw_close_to_tray.set_title("Sembunyikan ke Systray saat jendela ditutup (×)")
        self._sw_close_to_tray.set_subtitle(
            "Ikon tetap tampil di taskbar pojok kanan atas dan popup alert tetap muncul. Klik kanan ikon tray untuk Keluar."
        )
        self._sw_close_to_tray.set_active(bool(self._ui_prefs.get("close_to_tray", True)))
        self._sw_close_to_tray.connect("notify::active", self._on_tray_prefs_toggled)
        startup_grp.add(self._sw_close_to_tray)

        self._sw_start_minimized = Adw.SwitchRow()
        self._sw_start_minimized.set_use_markup(False)
        self._sw_start_minimized.set_title("Mulai tersembunyi di Systray saat Login (--minimized)")
        self._sw_start_minimized.set_subtitle(
            "Saat PC menyala/login, WatchDog langsung berjalan diam-diam di pojok kanan atas tanpa membuka jendela penuh"
        )
        self._sw_start_minimized.set_active(bool(self._ui_prefs.get("start_minimized_on_login", True)))
        self._sw_start_minimized.connect("notify::active", self._on_tray_prefs_toggled)
        startup_grp.add(self._sw_start_minimized)

        self._row_daemon_boot = Adw.ActionRow()
        self._row_daemon_boot.set_use_markup(False)
        self._row_daemon_boot.set_title("Jalankan Daemon Live (watchdogd) saat PC Dinyalakan")
        self._row_daemon_boot.set_subtitle("Memeriksa status layanan systemd...")

        self._btn_daemon_boot = Gtk.Button(label="Aktifkan saat Boot")
        self._btn_daemon_boot.set_valign(Gtk.Align.CENTER)
        self._btn_daemon_boot.connect("clicked", lambda *_: self._on_toggle_daemon_boot())
        self._row_daemon_boot.add_suffix(self._btn_daemon_boot)
        startup_grp.add(self._row_daemon_boot)

        desktop_row = Adw.ActionRow()
        desktop_row.set_use_markup(False)
        desktop_row.set_title("Ikon Aplikasi & Pintasan App Launcher")
        desktop_row.set_subtitle("Pasang ikon WatchDog dan entri menu di Ubuntu App Launcher / Dock")
        refresh_icon_btn = Gtk.Button(label="Perbarui Ikon")
        refresh_icon_btn.set_valign(Gtk.Align.CENTER)
        refresh_icon_btn.connect("clicked", lambda *_: self._refresh_desktop_icon())
        desktop_row.add_suffix(refresh_icon_btn)
        startup_grp.add(desktop_row)

        box.append(startup_grp)
        self._refresh_daemon_boot_status()

        # Threat Intelligence Group
        ti_grp = Adw.PreferencesGroup()
        ti_grp.set_title(GLib.markup_escape_text("Database Keamanan Siber (Threat Intelligence)"))
        ti_grp.set_description(
            "Otomatis mencocokkan IP/CIDR/domain dengan feed ancaman terbuka (Abuse.ch Feodo C2, Spamhaus DROP, Emerging Threats, Phishing Army, HaGeZi TIF)"
        )

        self._row_ti_status = Adw.ActionRow()
        self._row_ti_status.set_use_markup(False)
        self._row_ti_status.set_title("Status Database Indikator Ancaman (IOC)")
        self._row_ti_status.set_subtitle("Memuat status...")
        self._btn_sync_ti = Gtk.Button(label="🔄 Perbarui Sekarang")
        self._btn_sync_ti.set_valign(Gtk.Align.CENTER)
        self._btn_sync_ti.add_css_class("suggested-action")
        self._btn_sync_ti.connect("clicked", lambda *_: self._sync_threat_feeds())
        self._row_ti_status.add_suffix(self._btn_sync_ti)
        ti_grp.add(self._row_ti_status)

        self._sw_threat_intel = Adw.SwitchRow()
        self._sw_threat_intel.set_use_markup(False)
        self._sw_threat_intel.set_title("Aktifkan Pengecekan Threat Intelligence")
        self._sw_threat_intel.set_subtitle("Periksa setiap IP/domain publik terhadap database ancaman lokal di SQLite")
        self._sw_threat_intel.set_active(True)
        ti_grp.add(self._sw_threat_intel)

        self._sw_auto_block_threats = Adw.SwitchRow()
        self._sw_auto_block_threats.set_use_markup(False)
        self._sw_auto_block_threats.set_title("Auto-Blokir Ancaman Terkonfirmasi (Zero-Click Deny)")
        self._sw_auto_block_threats.set_subtitle("Langsung blokir koneksi ke IP/domain Botnet C2 / Malware tanpa mengganggu Anda")
        self._sw_auto_block_threats.set_active(True)
        ti_grp.add(self._sw_auto_block_threats)

        box.append(ti_grp)

        # AI Risk Analyst Group
        ai_grp = Adw.PreferencesGroup()
        ai_grp.set_title(GLib.markup_escape_text("AI Risk Analyst (Gemini API & Heuristik Lokal)"))
        ai_grp.set_description(
            "Menjelaskan koneksi dalam Bahasa Indonesia awam dan membantu Auto-Pilot mengambil keputusan cerdas"
        )

        self._sw_ai_enable = Adw.SwitchRow()
        self._sw_ai_enable.set_use_markup(False)
        self._sw_ai_enable.set_title("Aktifkan AI Risk Analyst")
        self._sw_ai_enable.set_subtitle("Gunakan Gemini API jika API Key diisi, atau fallback otomatis ke Analis Heuristik Lokal")
        self._sw_ai_enable.set_active(True)
        ai_grp.add(self._sw_ai_enable)

        self._entry_gemini_key = Adw.PasswordEntryRow()
        self._entry_gemini_key.set_title("Gemini API Key (opsional — aistudio.google.com/apikey)")
        ai_grp.add(self._entry_gemini_key)

        self._dd_gemini_model = Adw.ComboRow()
        self._dd_gemini_model.set_use_markup(False)
        self._dd_gemini_model.set_title("Model Gemini AI")
        self._dd_gemini_model.set_subtitle("Flash direkomendasikan untuk respons cepat & hemat kuota")
        self._gemini_models = [
            "gemini-3.8-flash",
            "gemini-3.6-flash",
            "gemini-3.5-flash-lite",
            "gemini-4-carbon",
        ]
        self._dd_gemini_model.set_model(Gtk.StringList.new(self._gemini_models))
        ai_grp.add(self._dd_gemini_model)

        self._row_ai_status = Adw.ActionRow()
        self._row_ai_status.set_use_markup(False)
        self._row_ai_status.set_title("Status Mesin AI")
        self._row_ai_status.set_subtitle("—")
        ai_grp.add(self._row_ai_status)

        box.append(ai_grp)

        # Firewall Policy Group
        policy_grp = Adw.PreferencesGroup()
        policy_grp.set_title(GLib.markup_escape_text("Kebijakan Interaktif & Fail-Safe"))
        policy_grp.set_description("Atur batas waktu konfirmasi popup dan perilaku saat timeout")

        self._spin_timeout = Adw.SpinRow.new_with_range(0, 300, 5)
        self._spin_timeout.set_title("Batas Waktu Popup Konfirmasi (detik)")
        self._spin_timeout.set_subtitle(
            "Default 60 detik (0 = tanpa timeout / tunggu manual). Timer otomatis dijeda saat Anda scroll detail."
        )
        self._spin_timeout.set_value(60)
        policy_grp.add(self._spin_timeout)

        self._dd_timeout_act = Adw.ComboRow(title="Aksi Saat Timeout")
        self._dd_timeout_act.set_subtitle("Direkomendasikan: Tolak Otomatis (Fail-Safe)")
        self._dd_timeout_act.set_model(Gtk.StringList.new(["Tolak Otomatis (Deny — Fail-Safe)", "Izinkan Otomatis (Allow)"]))
        policy_grp.add(self._dd_timeout_act)

        self._dd_no_ui_act = Adw.ComboRow(title="Aksi Saat GUI Tidak Terbuka")
        self._dd_no_ui_act.set_subtitle("Perilaku daemon untuk trafik baru yang belum punya aturan saat jendela UI ditutup")
        self._dd_no_ui_act.set_model(Gtk.StringList.new(["Izinkan + Catat Audit (Aman saat boot)", "Tolak Otomatis (Lockdown Ketat)"]))
        policy_grp.add(self._dd_no_ui_act)

        self._sw_loopback = Adw.SwitchRow(title="Awasi Trafik Loopback (lo / 127.0.0.1)")
        self._sw_loopback.set_subtitle("Default nonaktif agar IPC sistem lokal tidak memicu banyak popup")
        policy_grp.add(self._sw_loopback)

        box.append(policy_grp)

        # Enrichment Group
        enrich_grp = Adw.PreferencesGroup()
        enrich_grp.set_title("Pengayaan Informasi (Enrichment)")
        enrich_grp.set_description("Lookup dilakukan melalui socket khusus (SO_MARK) sehingga tidak pernah memicu loop firewall")

        self._sw_geoip = Adw.SwitchRow(title="Lookup GeoIP / ASN / ISP Tujuan")
        self._sw_geoip.set_subtitle("Menampilkan negara, kota, organisasi, dan ASN pemilik IP publik (di-cache di SQLite)")
        self._sw_geoip.set_active(True)
        enrich_grp.add(self._sw_geoip)

        self._sw_ptr = Adw.SwitchRow(title="Lookup Reverse DNS (PTR)")
        self._sw_ptr.set_subtitle("Mencari nama host balik untuk koneksi IP langsung tanpa catatan DNS")
        self._sw_ptr.set_active(True)
        enrich_grp.add(self._sw_ptr)

        box.append(enrich_grp)

        save_btn = Gtk.Button(label="Simpan Pengaturan")
        save_btn.add_css_class("suggested-action")
        save_btn.connect("clicked", lambda *_: self._save_settings())
        box.append(save_btn)

        # Diagnostics Group
        diag_grp = Adw.PreferencesGroup()
        diag_grp.set_title(GLib.markup_escape_text("Status & Diagnostik Daemon"))
        self._diag_status = Adw.ActionRow()
        self._diag_status.set_use_markup(False)
        self._diag_status.set_title("Status Engine")
        self._diag_status.set_subtitle("—")

        self._diag_socket = Adw.ActionRow()
        self._diag_socket.set_use_markup(False)
        self._diag_socket.set_title("IPC Socket")
        self._diag_socket.set_subtitle(self._socket_path)

        self._diag_cache = Adw.ActionRow()
        self._diag_cache.set_use_markup(False)
        self._diag_cache.set_title("Cache DNS & GeoIP")
        self._diag_cache.set_subtitle("—")

        self._diag_uptime = Adw.ActionRow()
        self._diag_uptime.set_use_markup(False)
        self._diag_uptime.set_title("Uptime & Versi")
        self._diag_uptime.set_subtitle("—")

        for r in [self._diag_status, self._diag_socket, self._diag_cache, self._diag_uptime]:
            diag_grp.add(r)
        box.append(diag_grp)

        clamp.set_child(box)
        scroll.set_child(clamp)
        return scroll

    def _sync_settings_ui(self) -> None:
        if not self._config:
            return
        self._updating_controls = True
        try:
            mode = self._config.get("mode", "auto_pilot")
            mode_idx = self._mode_keys.index(mode) if mode in self._mode_keys else 0
            self._mode_dropdown.set_selected(mode_idx)

            self._spin_timeout.set_value(float(self._config.get("prompt_timeout_secs", 60)))
            self._dd_timeout_act.set_selected(0 if self._config.get("timeout_action", "deny") == "deny" else 1)
            self._dd_no_ui_act.set_selected(0 if self._config.get("no_ui_action", "allow") == "allow" else 1)
            self._sw_loopback.set_active(bool(self._config.get("monitor_loopback", False)))
            self._sw_geoip.set_active(bool(self._config.get("enable_geoip", True)))
            self._sw_ptr.set_active(bool(self._config.get("enable_reverse_dns", True)))

            self._sw_threat_intel.set_active(bool(self._config.get("enable_threat_intel", True)))
            self._sw_auto_block_threats.set_active(bool(self._config.get("auto_block_threats", True)))
            self._sw_ai_enable.set_active(bool(self._config.get("enable_ai_analysis", True)))

            api_key = str(self._config.get("gemini_api_key", ""))
            if self._entry_gemini_key.get_text() != api_key:
                self._entry_gemini_key.set_text(api_key)

            model = str(self._config.get("gemini_model", "gemini-3.8-flash"))
            if model in self._gemini_models:
                self._dd_gemini_model.set_selected(self._gemini_models.index(model))
        finally:
            self._updating_controls = False

    def _save_settings(self) -> None:
        if not self._config:
            self._show_toast("Belum terhubung ke daemon.")
            return
        new_cfg = dict(self._config)
        new_cfg["prompt_timeout_secs"] = int(self._spin_timeout.get_value())
        new_cfg["timeout_action"] = "deny" if self._dd_timeout_act.get_selected() == 0 else "allow"
        new_cfg["no_ui_action"] = "allow" if self._dd_no_ui_act.get_selected() == 0 else "deny"
        new_cfg["monitor_loopback"] = self._sw_loopback.get_active()
        new_cfg["enable_geoip"] = self._sw_geoip.get_active()
        new_cfg["enable_reverse_dns"] = self._sw_ptr.get_active()
        new_cfg["enable_threat_intel"] = self._sw_threat_intel.get_active()
        new_cfg["auto_block_threats"] = self._sw_auto_block_threats.get_active()
        new_cfg["enable_ai_analysis"] = self._sw_ai_enable.get_active()
        new_cfg["gemini_api_key"] = self._entry_gemini_key.get_text().strip()
        m_idx = self._dd_gemini_model.get_selected()
        new_cfg["gemini_model"] = (
            self._gemini_models[m_idx] if 0 <= m_idx < len(self._gemini_models) else "gemini-3.8-flash"
        )
        self._client.update_config(new_cfg)

    def _sync_threat_feeds(self) -> None:
        if not self._client.connected:
            self._show_toast("Belum terhubung ke daemon watchdogd.")
            return
        self._btn_sync_ti.set_sensitive(False)
        self._btn_sync_ti.set_label("Menyinkronkan...")
        self._client.sync_threat_feeds()
        self._show_toast("Mengunduh feed Threat Intelligence (Abuse.ch, Spamhaus, Emerging Threats)...")

    def _on_ui_autostart_toggled(self, sw: Adw.SwitchRow, _pspec: Any) -> None:
        if self._updating_controls:
            return
        desired = sw.get_active()
        ok, msg = set_ui_autostart(
            desired, start_minimized=bool(self._ui_prefs.get("start_minimized_on_login", True))
        )
        self._show_toast(msg)
        if not ok:
            self._updating_controls = True
            try:
                sw.set_active(is_ui_autostart_enabled())
            finally:
                self._updating_controls = False

    def _on_tray_prefs_toggled(self, _sw: Adw.SwitchRow, _pspec: Any) -> None:
        if self._updating_controls:
            return
        self._ui_prefs["close_to_tray"] = self._sw_close_to_tray.get_active()
        self._ui_prefs["start_minimized_on_login"] = self._sw_start_minimized.get_active()
        save_ui_prefs(self._ui_prefs)
        # Keep autostart desktop entry in sync if UI autostart is enabled
        if is_ui_autostart_enabled():
            set_ui_autostart(True, start_minimized=self._ui_prefs["start_minimized_on_login"])
        self._show_toast("Preferensi Systray disimpan")

    def _refresh_daemon_boot_status(self) -> None:
        st = get_daemon_boot_status()
        self._daemon_boot_enabled = st["enabled"]
        if st["enabled"] and st["active"]:
            self._row_daemon_boot.set_subtitle(
                "Status: AKTIF & otomatis berjalan saat boot (systemd watchdogd.service)"
            )
            self._btn_daemon_boot.set_label("Nonaktifkan")
            self._btn_daemon_boot.remove_css_class("suggested-action")
            self._btn_daemon_boot.add_css_class("destructive-action")
        elif st["enabled"]:
            self._row_daemon_boot.set_subtitle(
                "Status: Diaktifkan saat boot, namun saat ini sedang berhenti"
            )
            self._btn_daemon_boot.set_label("Nonaktifkan")
            self._btn_daemon_boot.remove_css_class("suggested-action")
            self._btn_daemon_boot.add_css_class("destructive-action")
        else:
            self._row_daemon_boot.set_subtitle(
                "Status: Belum aktif saat boot — klik untuk install & aktifkan otomatis (tanpa password tiap login)"
            )
            self._btn_daemon_boot.set_label("Aktifkan saat Boot")
            self._btn_daemon_boot.remove_css_class("destructive-action")
            self._btn_daemon_boot.add_css_class("suggested-action")
        self._btn_daemon_boot.set_sensitive(True)

    def _on_toggle_daemon_boot(self) -> None:
        enable = not getattr(self, "_daemon_boot_enabled", False)
        self._btn_daemon_boot.set_sensitive(False)
        self._btn_daemon_boot.set_label("Memproses...")

        def _done(ok: bool, msg: str) -> bool:
            self._show_toast(msg)
            self._refresh_daemon_boot_status()
            if ok and enable:
                # Automatically switch UI to live socket once systemd starts watchdogd
                live_sock = "/run/watchdog/watchdog.sock"
                if self._socket_path != live_sock:
                    self._socket_path = live_sock
                    self._diag_socket.set_subtitle(live_sock)
                    self._client.switch_socket(live_sock)
                # Also recommend/sync UI autostart if not yet on
                if not is_ui_autostart_enabled():
                    set_ui_autostart(True)
                    self._updating_controls = True
                    try:
                        self._sw_ui_autostart.set_active(True)
                    finally:
                        self._updating_controls = False
            return False

        toggle_daemon_boot_async(enable, _done)

    def _refresh_desktop_icon(self) -> None:
        _ok, msg = ensure_user_desktop_and_icon()
        self._show_toast(msg)

    # ------------------------------------------------------------------ Callbacks & IPC

    def _on_mode_dropdown_changed(self, dropdown: Gtk.DropDown, _pspec: Any) -> None:
        if self._updating_controls or not self._client.connected:
            return
        idx = dropdown.get_selected()
        mode = self._mode_keys[idx] if 0 <= idx < len(self._mode_keys) else "auto_pilot"
        self._client.set_mode(mode)

    def _on_tab_changed(self, stack: Adw.ViewStack, _pspec: Any) -> None:
        name = stack.get_visible_child_name()
        if not self._client.connected:
            return
        if name == "rules":
            self._client.get_rules()
        elif name == "apps":
            self._client.get_app_summary()
        elif name == "traffic":
            if self._events_dirty:
                self._events_dirty = False
                self._render_events_list()
            else:
                self._refresh_events_query()
        elif name == "settings":
            self._refresh_daemon_boot_status()

    def _handle_prompt_decision(
        self, prompt_id: str, action: str, duration: str, scope: str
    ) -> None:
        self._client.submit_decision(
            prompt_id=prompt_id,
            action=action,
            duration=duration,
            scope=scope,
        )

    def _handle_prompt_extend(self, prompt_id: str, secs: int) -> None:
        self._client.extend_prompt(prompt_id, secs)

    def _handle_prompt_pause(self, prompt_id: str, paused: bool) -> None:
        self._client.pause_prompt(prompt_id, paused)

    def _handle_reanalyze_ai(self, ev: dict[str, Any]) -> None:
        if not self._client.connected:
            self._show_toast("Belum terhubung ke daemon.")
            return
        self._client.analyze_event_with_ai(ev, force_refresh=True)

    def _on_connection_changed(self, connected: bool, reason: str) -> bool:
        self._offline_banner.set_revealed(not connected)
        for cls in ("status-online", "status-sim", "status-offline"):
            self._conn_badge.remove_css_class(cls)
        if connected:
            self._conn_badge.set_label("Terhubung")
            self._conn_badge.add_css_class("status-online")
        else:
            self._conn_badge.set_label("Terputus")
            self._conn_badge.add_css_class("status-offline")
            self._offline_banner.set_title(
                f"{reason}. Jalankan daemon dengan 'sudo ./scripts/run-live.sh' (intersepsi nyata) atau './scripts/run-demo.sh' (simulasi)."
            )
        return False

    def _on_server_message(self, msg: dict[str, Any]) -> bool:
        mtype = msg.get("type")

        if mtype == "hello":
            self._daemon_version = str(msg.get("version", "0.1.0"))
            self._config = msg.get("config") or {}
            self._stats = msg.get("stats") or {}
            self._sync_settings_ui()
            self._update_stats_ui()
            self._client.get_app_summary()

        elif mtype == "state_update":
            new_cfg = msg.get("config")
            cfg_changed = bool(new_cfg and new_cfg != self._config)
            if new_cfg:
                self._config = new_cfg
            self._stats = msg.get("stats") or self._stats
            if cfg_changed:
                self._sync_settings_ui()
            self._update_stats_ui()

        elif mtype == "prompt_request":
            prompt = msg.get("prompt")
            if prompt:
                self._prompt_window.enqueue_prompt(prompt)

        elif mtype == "prompt_resolved":
            pid = msg.get("prompt_id", "")
            verdict = str(msg.get("verdict", "")).upper()
            reason = msg.get("reason", "")
            self._prompt_window.handle_prompt_resolved(pid)
            if "timeout" in reason:
                self._show_toast(f"Prompt timeout — otomatis {verdict} ({reason})")

        elif mtype == "prompt_timer_updated":
            self._prompt_window.handle_timer_updated(
                str(msg.get("prompt_id", "")),
                int(msg.get("expires_at", 0)),
                int(msg.get("timeout_secs", 60)),
                bool(msg.get("paused", False)),
            )

        elif mtype == "connection_event":
            ev = msg.get("event")
            if ev:
                self._events.insert(0, ev)
                if len(self._events) > 250:
                    self._events.pop()
                if str(ev.get("verdict_reason", "")).startswith("auto_block_threat_intel"):
                    ti = ev.get("threat_intel") or {}
                    self._show_toast(
                        f"⛔ Ancaman diblokir otomatis: {ti.get('feed', 'Threat Intel')} ({ev.get('dst_ip')})"
                    )
                if not self._search_entry.get_text().strip():
                    if self.get_visible() and self._view_stack.get_visible_child_name() == "traffic":
                        self._prepend_event_row(ev)
                    else:
                        self._events_dirty = True

        elif mtype == "ai_analysis_result":
            ev_id = str(msg.get("event_id", ""))
            analysis = msg.get("analysis") or {}
            self._prompt_window.handle_ai_result(ev_id, analysis)
            if ev_id in self._open_inspectors:
                self._open_inspectors[ev_id].update_ai_analysis(analysis)
            for item in self._events:
                if item.get("id") == ev_id:
                    item["ai_analysis"] = analysis
                    break

        elif mtype == "events_history":
            self._events = (msg.get("events") or [])[:250]
            if self.get_visible():
                self._events_dirty = False
                self._render_events_list()
            else:
                self._events_dirty = True

        elif mtype == "rules_list":
            self._rules = msg.get("rules") or []
            self._render_rules_list()

        elif mtype == "app_summary_list":
            self._apps = msg.get("apps") or []
            self._render_apps_list()

        elif mtype == "ack":
            text = msg.get("message")
            if text:
                self._show_toast(str(text))

        return False

    def _update_stats_ui(self) -> None:
        st = self._stats
        self._kpi_allowed[1].set_label(str(st.get("allowed_count", 0)))
        self._kpi_denied[1].set_label(str(st.get("denied_count", 0)))
        self._kpi_rules[1].set_label(str(st.get("active_rules", 0)))
        self._kpi_pending[1].set_label(str(st.get("pending_prompts", 0)))

        # Update header badge & Simulation bar to distinguish Live NFQUEUE vs Simulation
        if self._client.connected:
            for cls in ("status-online", "status-sim", "status-offline"):
                self._conn_badge.remove_css_class(cls)
            if st.get("simulation_mode"):
                self._conn_badge.set_label("Mode Simulasi")
                self._conn_badge.add_css_class("status-sim")
                self._sim_bar.set_visible(True)
                self._live_btn.set_visible(True)
            elif st.get("nft_active"):
                self._conn_badge.set_label("● Aktif — Live NFQUEUE")
                self._conn_badge.add_css_class("status-online")
                self._sim_bar.set_visible(False)
                self._live_btn.set_visible(False)
            else:
                self._conn_badge.set_label("Live (Jeda)")
                self._conn_badge.add_css_class("status-sim")
                self._sim_bar.set_visible(False)
                self._live_btn.set_visible(False)
        else:
            self._sim_bar.set_visible(False)
            self._live_btn.set_visible(True)

        # Update diagnostics + Threat Intel + AI status rows
        ti_st = st.get("threat_stats") or {}
        total_iocs = (
            int(ti_st.get("total_ips", 0))
            + int(ti_st.get("total_cidrs", 0))
            + int(ti_st.get("total_domains", 0))
        )
        feeds = ", ".join(ti_st.get("feeds_loaded") or []) or "Built-in Seed"
        last_sync = int(ti_st.get("last_sync_ts", 0))
        sync_str = _fmt_ts(last_sync) if last_sync > 0 else "Belum sinkronisasi online"
        ti_sub = (
            f"{total_iocs:,} indikator ({ti_st.get('total_ips', 0)} IP, {ti_st.get('total_cidrs', 0)} CIDR, {ti_st.get('total_domains', 0)} domain)  •  Feed: {feeds}  •  Terakhir: {sync_str}"
        )
        if ti_st.get("last_error"):
            ti_sub += f"  •  Catatan: {ti_st['last_error']}"
        self._row_ti_status.set_subtitle(ti_sub)
        if ti_st.get("syncing"):
            self._btn_sync_ti.set_sensitive(False)
            self._btn_sync_ti.set_label("Menyinkronkan...")
        else:
            self._btn_sync_ti.set_sensitive(True)
            self._btn_sync_ti.set_label("🔄 Perbarui Sekarang")

        has_key = bool(str(self._config.get("gemini_api_key", "")).strip())
        ai_on = bool(self._config.get("enable_ai_analysis", True))
        if ai_on and has_key:
            ai_desc = f"AKTIF — Gemini API ({self._config.get('gemini_model', 'gemini-3.8-flash')})  •  Cache AI: {st.get('ai_cache_entries', 0)} entri"
        elif ai_on:
            ai_desc = f"AKTIF — Analis Heuristik Lokal (isi Gemini API Key di atas untuk analisis AI cloud)  •  Cache: {st.get('ai_cache_entries', 0)} entri"
        else:
            ai_desc = "Nonaktif"
        self._row_ai_status.set_subtitle(ai_desc)

        engine_desc = (
            "Mode Simulasi (tanpa NFQUEUE)"
            if st.get("simulation_mode")
            else (
                f"Live NFQUEUE #{self._config.get('nfqueue_num', 5744)} + DNS Tap #{self._config.get('dns_tap_queue_num', 5745)} (nftables: {'AKTIF' if st.get('nft_active') else 'NONAKTIF'})"
            )
        )
        self._diag_status.set_subtitle(engine_desc)
        self._diag_cache.set_subtitle(
            f"DNS: {st.get('dns_cache_entries', 0)}  •  GeoIP: {st.get('geo_cache_entries', 0)}  •  Auto-Allow: {st.get('auto_allowed_count', 0)}  •  Threat Blocked: {st.get('threat_blocked_count', 0)}"
        )
        self._diag_uptime.set_subtitle(
            f"watchdogd v{self._daemon_version}  •  Uptime: {_fmt_uptime(int(st.get('uptime_secs', 0)))}  •  Klien UI: {st.get('connected_clients', 0)}"
        )

        # Keep top-right Systray tooltip & menu radio state synchronized
        mode_key = str(self._config.get("mode", "auto_pilot"))
        mode_labels = {
            "auto_pilot": "Auto-Pilot",
            "smart_guard": "Smart Guard",
            "interactive": "Interaktif",
            "monitor": "Monitor",
            "paused": "Jeda",
        }
        m_lbl = mode_labels.get(mode_key, mode_key)
        engine_lbl = "Simulasi" if st.get("simulation_mode") else ("Live NFQUEUE" if st.get("nft_active") else "Jeda")
        tray_status = f"WatchDog ({m_lbl} • {engine_lbl}) — Allow: {st.get('allowed_count', 0)}, Deny: {st.get('denied_count', 0)}"
        self._tray.update_state(tray_status, mode_key)
