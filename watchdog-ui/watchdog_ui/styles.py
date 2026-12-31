"""Libadwaita/GTK4 custom stylesheet for WatchDog."""

from gi.repository import Gdk, Gtk

WATCHDOG_CSS = """
.pill-badge {
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 0.82em;
    font-weight: 700;
    letter-spacing: 0.03em;
}

.dir-outbound {
    background-color: alpha(#3584e4, 0.18);
    color: #3584e4;
}

.dir-inbound {
    background-color: alpha(#e66100, 0.20);
    color: #e66100;
}

.verdict-allow {
    background-color: alpha(#2ec27e, 0.18);
    color: #26a269;
}

.verdict-deny {
    background-color: alpha(#e01b24, 0.18);
    color: #e01b24;
}

.risk-low {
    background-color: alpha(#2ec27e, 0.18);
    color: #26a269;
}

.risk-medium {
    background-color: alpha(#f5c211, 0.24);
    color: #c68400;
}

.risk-high {
    background-color: alpha(#e01b24, 0.22);
    color: #e01b24;
}

.status-online {
    background-color: alpha(#2ec27e, 0.18);
    color: #26a269;
}

.status-sim {
    background-color: alpha(#9141ac, 0.20);
    color: #9141ac;
}

.status-offline {
    background-color: alpha(#e01b24, 0.18);
    color: #e01b24;
}

.kpi-card {
    background-color: alpha(@card_bg_color, 1.0);
    border: 1px solid alpha(@borders, 0.8);
    border-radius: 12px;
    padding: 14px 16px;
}

.kpi-value {
    font-size: 2.0em;
    font-weight: 800;
}

.kpi-allow {
    color: #2ec27e;
}

.kpi-deny {
    color: #f66151;
}

.kpi-rules {
    color: #62a0ea;
}

.kpi-pending {
    color: #f8e45c;
}

.kpi-label {
    font-size: 0.85em;
    opacity: 0.72;
}

.sim-bar {
    background-color: alpha(#9141ac, 0.14);
    border-bottom: 1px solid alpha(#9141ac, 0.35);
    padding: 8px 16px;
}

.live-btn {
    background-color: #26a269;
    color: white;
    font-weight: 700;
}

.live-btn:hover {
    background-color: #2ec27e;
}

.ai-card {
    background-color: alpha(#62a0ea, 0.10);
    border: 1px solid alpha(#62a0ea, 0.35);
    border-radius: 12px;
    padding: 12px 14px;
}

.ai-card-deny {
    background-color: alpha(#e01b24, 0.14);
    border: 1px solid alpha(#e01b24, 0.45);
    border-radius: 12px;
    padding: 12px 14px;
}

.ai-card-allow {
    background-color: alpha(#2ec27e, 0.10);
    border: 1px solid alpha(#2ec27e, 0.35);
    border-radius: 12px;
    padding: 12px 14px;
}

.threat-banner-hit {
    background-color: alpha(#e01b24, 0.22);
    border: 1.5px solid #e01b24;
    border-radius: 10px;
    padding: 10px 14px;
}

.threat-banner-clean {
    background-color: alpha(#2ec27e, 0.10);
    border: 1px solid alpha(#2ec27e, 0.30);
    border-radius: 10px;
    padding: 8px 12px;
}

.pill-auto {
    background-color: alpha(#9141ac, 0.18);
    color: #c061cb;
}

.pill-threat {
    background-color: #e01b24;
    color: white;
}

.mono-box {
    font-family: monospace;
    font-size: 0.88em;
    background-color: alpha(@window_fg_color, 0.06);
    border-radius: 8px;
    padding: 8px 10px;
}

.alert-hero-high {
    background-color: alpha(#e01b24, 0.12);
    border: 1px solid alpha(#e01b24, 0.35);
    border-radius: 12px;
    padding: 14px 16px;
}

.alert-hero-medium {
    background-color: alpha(#f5c211, 0.14);
    border: 1px solid alpha(#e5a50a, 0.40);
    border-radius: 12px;
    padding: 14px 16px;
}

.alert-hero-low {
    background-color: alpha(#2ec27e, 0.10);
    border: 1px solid alpha(#26a269, 0.35);
    border-radius: 12px;
    padding: 14px 16px;
}

.allow-btn {
    background-color: #26a269;
    color: white;
    font-weight: 700;
    padding: 10px 22px;
    border-radius: 8px;
}

.allow-btn:hover {
    background-color: #2ec27e;
}

.deny-btn {
    background-color: #c01c28;
    color: white;
    font-weight: 700;
    padding: 10px 22px;
    border-radius: 8px;
}

.deny-btn:hover {
    background-color: #e01b24;
}

.event-row {
    padding: 8px 12px;
}

.subtle-caption {
    font-size: 0.84em;
    opacity: 0.72;
}

.deleted-flag {
    background-color: #e01b24;
    color: white;
    border-radius: 6px;
    padding: 2px 6px;
    font-size: 0.78em;
    font-weight: 700;
}
"""


def install_css() -> None:
    provider = Gtk.CssProvider()
    provider.load_from_string(WATCHDOG_CSS)
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
