"""Interactive Allow/Deny Alert Popup Window for WatchDog."""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from gi.repository import Adw, Gdk, GLib, Gtk

from .event_details import EventDetailsView

SCOPE_OPTIONS = [
    ("app_host_port", "Aplikasi + Host/IP + Port ini (Direkomendasikan)"),
    ("app_host", "Aplikasi + Host/IP ini (Semua Port)"),
    ("app_only", "Semua trafik dari/ke Aplikasi ini"),
    ("host_port", "Semua aplikasi ke Host/IP + Port ini"),
    ("host_only", "Semua aplikasi ke Host/IP ini"),
    ("port_only", "Semua trafik pada Port ini"),
]

DURATION_OPTIONS = [
    ("always", "Permanen (Simpan ke Database)"),
    ("until_reboot", "Sampai Reboot / Sesi Ini"),
    ("once", "Sekali Ini Saja"),
]


class PromptWindow(Adw.Window):
    """Urgent interactive prompt showing complete connection details + Allow/Deny controls."""

    def __init__(
        self,
        app: Adw.Application,
        on_decision: Callable[[str, str, str, str], None],
        on_extend: Optional[Callable[[str, int], None]] = None,
        on_pause: Optional[Callable[[str, bool], None]] = None,
        on_reanalyze_ai: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        super().__init__(application=app)
        self.set_title("WatchDog — Peringatan Koneksi Jaringan")
        self.set_icon_name("id.watchdog.Firewall")
        self.set_default_size(900, 820)
        self.set_deletable(False)  # Force explicit Allow/Deny or timeout

        self._on_decision = on_decision
        self._on_extend = on_extend
        self._on_pause = on_pause
        self._on_reanalyze_ai = on_reanalyze_ai
        self._queue: list[dict[str, Any]] = []
        self._current_prompt: Optional[dict[str, Any]] = None
        self._current_details_view: Optional[EventDetailsView] = None
        self._timer_id: Optional[int] = None
        self._timer_paused = False
        self._user_resumed = False

        self._build_shell()
        self._install_shortcuts()

    def _build_shell(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        # HeaderBar
        header = Adw.HeaderBar()
        header.set_show_end_title_buttons(False)
        title_widget = Adw.WindowTitle(
            title="Konfirmasi Trafik Jaringan",
            subtitle="Periksa asal proses dan tujuan sebelum mengizinkan",
        )
        header.set_title_widget(title_widget)

        self._queue_badge = Gtk.Label(label="")
        self._queue_badge.add_css_class("pill-badge")
        self._queue_badge.add_css_class("risk-medium")
        self._queue_badge.set_visible(False)
        header.pack_end(self._queue_badge)
        root.append(header)

        # Countdown progress bar + label + Pause / +30s controls
        timer_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        timer_box.set_margin_start(18)
        timer_box.set_margin_end(18)
        timer_box.set_margin_top(10)
        timer_box.set_margin_bottom(6)

        timer_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._timer_label = Gtk.Label(label="Menunggu keputusan...", xalign=0)
        self._timer_label.add_css_class("caption-heading")
        self._timer_label.set_hexpand(True)
        timer_top.append(self._timer_label)

        self._extend_btn = Gtk.Button(label="+60 detik")
        self._extend_btn.add_css_class("flat")
        self._extend_btn.set_tooltip_text("Tambahkan 60 detik lagi untuk memeriksa detail")
        self._extend_btn.connect("clicked", lambda *_: self._extend_current(60))
        timer_top.append(self._extend_btn)

        self._pause_btn = Gtk.Button(label="⏸ Tahan Timer")
        self._pause_btn.set_tooltip_text("Hentikan hitung mundur sementara Anda membaca detail")
        self._pause_btn.connect("clicked", lambda *_: self._toggle_pause())
        timer_top.append(self._pause_btn)

        timer_box.append(timer_top)

        self._progress = Gtk.ProgressBar()
        self._progress.set_fraction(1.0)
        timer_box.append(self._progress)
        root.append(timer_box)

        # Scrollable details area (auto-pauses timer when user scrolls to inspect details!)
        self._scroll = Gtk.ScrolledWindow()
        self._scroll.set_vexpand(True)
        self._scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        vadj = self._scroll.get_vadjustment()
        vadj.connect("value-changed", self._on_user_scrolled)

        self._details_container = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._details_container.set_margin_start(18)
        self._details_container.set_margin_end(18)
        self._details_container.set_margin_top(6)
        self._details_container.set_margin_bottom(12)
        self._scroll.set_child(self._details_container)
        root.append(self._scroll)

        # Bottom Decision Controls Bar
        sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        root.append(sep)

        controls = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        controls.set_margin_start(18)
        controls.set_margin_end(18)
        controls.set_margin_top(12)
        controls.set_margin_bottom(16)

        selectors_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        selectors_row.set_homogeneous(True)

        # Scope dropdown
        scope_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        scope_lbl = Gtk.Label(label="Cakupan Aturan (Scope)", xalign=0)
        scope_lbl.add_css_class("caption-heading")
        scope_box.append(scope_lbl)
        self._scope_dropdown = Gtk.DropDown.new_from_strings([label for _, label in SCOPE_OPTIONS])
        self._scope_dropdown.set_selected(0)
        self._scope_dropdown.connect("notify::selected", lambda *_: self._auto_pause_on_interact())
        scope_box.append(self._scope_dropdown)
        selectors_row.append(scope_box)

        # Duration dropdown
        dur_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        dur_lbl = Gtk.Label(label="Durasi Keputusan", xalign=0)
        dur_lbl.add_css_class("caption-heading")
        dur_box.append(dur_lbl)
        self._duration_dropdown = Gtk.DropDown.new_from_strings(
            [label for _, label in DURATION_OPTIONS]
        )
        self._duration_dropdown.set_selected(0)
        self._duration_dropdown.connect("notify::selected", lambda *_: self._auto_pause_on_interact())
        dur_box.append(self._duration_dropdown)
        selectors_row.append(dur_box)

        controls.append(selectors_row)

        # Action Buttons
        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        btn_row.set_homogeneous(True)

        self._deny_btn = Gtk.Button(label="✕  TOLAK (Deny)")
        self._deny_btn.add_css_class("deny-btn")
        self._deny_btn.connect("clicked", lambda *_: self._submit("deny"))
        btn_row.append(self._deny_btn)

        self._allow_btn = Gtk.Button(label="✓  IZINKAN (Allow)")
        self._allow_btn.add_css_class("allow-btn")
        self._allow_btn.connect("clicked", lambda *_: self._submit("allow"))
        btn_row.append(self._allow_btn)

        controls.append(btn_row)
        root.append(controls)

        self.set_content(root)

    def _install_shortcuts(self) -> None:
        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

    def _on_key_pressed(self, _ctrl: Any, keyval: int, _keycode: int, _state: Any) -> bool:
        if keyval == Gdk.KEY_Escape:
            self._submit("deny")
            return True
        if keyval == Gdk.KEY_space:
            self._toggle_pause()
            return True
        return False

    def _on_user_scrolled(self, adj: Gtk.Adjustment) -> None:
        if adj.get_value() > 10:
            self._auto_pause_on_interact()

    def _auto_pause_on_interact(self) -> None:
        """Automatically pause countdown when the user actively inspects/configures the prompt."""
        if self._current_prompt is None or self._timer_paused or self._user_resumed:
            return
        if int(self._current_prompt.get("timeout_secs", 60)) == 0:
            return
        self._set_paused(True)

    def _toggle_pause(self) -> None:
        if self._current_prompt is None:
            return
        if self._timer_paused:
            self._user_resumed = True
            self._set_paused(False)
        else:
            self._user_resumed = False
            self._set_paused(True)

    def _set_paused(self, paused: bool) -> None:
        if self._current_prompt is None:
            return
        self._timer_paused = paused
        pid = str(self._current_prompt.get("prompt_id", ""))
        if self._on_pause:
            self._on_pause(pid, paused)
        self._update_pause_button()
        self._tick_countdown()

    def _extend_current(self, secs: int) -> None:
        if self._current_prompt is None:
            return
        pid = str(self._current_prompt.get("prompt_id", ""))
        self._timer_paused = False
        self._user_resumed = False
        self._current_prompt["timeout_secs"] = secs
        self._current_prompt["expires_at"] = time.time() + secs
        if self._on_extend:
            self._on_extend(pid, secs)
        self._update_pause_button()
        self._tick_countdown()

    def _update_pause_button(self) -> None:
        if self._timer_paused:
            self._pause_btn.set_label("▶ Lanjutkan Timer")
        else:
            self._pause_btn.set_label("⏸ Tahan Timer")

    def handle_timer_updated(
        self, prompt_id: str, expires_at: int, timeout_secs: int, paused: bool
    ) -> None:
        if self._current_prompt and self._current_prompt.get("prompt_id") == prompt_id:
            self._current_prompt["expires_at"] = expires_at
            self._current_prompt["timeout_secs"] = timeout_secs
            self._timer_paused = paused
            self._update_pause_button()
            self._tick_countdown()

    def enqueue_prompt(self, prompt: dict[str, Any]) -> None:
        pid = prompt.get("prompt_id")
        if self._current_prompt and self._current_prompt.get("prompt_id") == pid:
            return
        if any(p.get("prompt_id") == pid for p in self._queue):
            return

        if self._current_prompt is None:
            self._show_prompt(prompt)
        else:
            self._queue.append(prompt)
            self._update_queue_badge()

    def handle_prompt_resolved(self, prompt_id: str) -> None:
        self._queue = [p for p in self._queue if p.get("prompt_id") != prompt_id]
        if self._current_prompt and self._current_prompt.get("prompt_id") == prompt_id:
            self._advance_next()
        else:
            self._update_queue_badge()

    def _update_queue_badge(self) -> None:
        count = len(self._queue)
        if count > 0:
            self._queue_badge.set_label(f"+{count} antrean menunggu")
            self._queue_badge.set_visible(True)
        else:
            self._queue_badge.set_visible(False)

    def _show_prompt(self, prompt: dict[str, Any]) -> None:
        self._current_prompt = dict(prompt)
        self._timer_paused = False
        self._user_resumed = False
        self._update_queue_badge()

        # Reset scroll to top before adding new details
        self._scroll.get_vadjustment().set_value(0)

        # Clear previous details
        child = self._details_container.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._details_container.remove(child)
            child = nxt

        event = self._current_prompt.get("event") or {}
        details_view = EventDetailsView(event, on_reanalyze_ai=self._handle_ai_click)
        self._current_details_view = details_view
        self._details_container.append(details_view)

        # Reset dropdowns to sensible defaults
        self._scope_dropdown.set_selected(0)
        self._duration_dropdown.set_selected(0)

        # Give this newly displayed prompt a FRESH full timer from the daemon
        # (so prompts that waited in the queue never appear with only 1-2s left!)
        timeout_secs = int(self._current_prompt.get("timeout_secs", 60))
        pid = str(self._current_prompt.get("prompt_id", ""))
        if timeout_secs > 0:
            self._current_prompt["expires_at"] = time.time() + timeout_secs
            if self._on_extend:
                self._on_extend(pid, timeout_secs)
            self._pause_btn.set_visible(True)
            self._extend_btn.set_visible(True)
        else:
            self._timer_paused = True
            self._pause_btn.set_visible(False)
            self._extend_btn.set_visible(False)

        self._update_pause_button()

        # Start countdown timer
        if self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None
        self._tick_countdown()
        self._timer_id = GLib.timeout_add(200, self._tick_countdown)

        self.present()

    def _handle_ai_click(self, ev: dict[str, Any]) -> None:
        self._auto_pause_on_interact()
        if self._on_reanalyze_ai:
            self._on_reanalyze_ai(ev)

    def handle_ai_result(self, event_id: str, analysis: dict[str, Any]) -> None:
        if (
            self._current_prompt
            and self._current_details_view is not None
            and (self._current_prompt.get("event") or {}).get("id") == event_id
        ):
            self._current_details_view.update_ai_analysis(analysis)

    def _tick_countdown(self) -> bool:
        if self._current_prompt is None:
            self._timer_id = None
            return False

        timeout_secs = int(self._current_prompt.get("timeout_secs", 60))
        if timeout_secs == 0:
            self._timer_label.set_label(
                "Mode Manual (tanpa timeout) — pelajari detail lalu klik Izinkan atau Tolak"
            )
            self._progress.set_fraction(1.0)
            return True

        if self._timer_paused:
            self._timer_label.set_label(
                "⏸ Timer ditahan saat Anda membaca detail — klik Izinkan / Tolak kapan saja"
            )
            return True

        now = time.time()
        expires_at = float(self._current_prompt.get("expires_at", now + timeout_secs))
        total = max(1.0, float(timeout_secs))
        remaining = max(0.0, expires_at - now)
        fraction = min(1.0, remaining / total)

        default_act = self._current_prompt.get("default_action", "deny")
        action_text = "DITOLAK (Fail-Safe)" if default_act == "deny" else "DIIZINKAN"
        self._timer_label.set_label(
            f"Otomatis {action_text} dalam {int(remaining + 0.9)} detik (scroll detail atau klik 'Tahan Timer' untuk menjeda)"
        )
        self._progress.set_fraction(fraction)

        if remaining <= 0.0:
            self._timer_id = None
            return False
        return True

    def _submit(self, action: str) -> None:
        if self._current_prompt is None:
            return
        prompt_id = str(self._current_prompt.get("prompt_id", ""))
        scope_idx = self._scope_dropdown.get_selected()
        dur_idx = self._duration_dropdown.get_selected()
        scope_key = SCOPE_OPTIONS[scope_idx][0] if 0 <= scope_idx < len(SCOPE_OPTIONS) else "app_host_port"
        dur_key = DURATION_OPTIONS[dur_idx][0] if 0 <= dur_idx < len(DURATION_OPTIONS) else "always"

        self._on_decision(prompt_id, action, dur_key, scope_key)
        self._advance_next()

    def _advance_next(self) -> None:
        if self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None

        if self._queue:
            nxt = self._queue.pop(0)
            self._show_prompt(nxt)
        else:
            self._current_prompt = None
            self._update_queue_badge()
            self.set_visible(False)
