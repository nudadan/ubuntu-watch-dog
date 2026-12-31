"""Reusable rich GTK4/Libadwaita forensic details view for a ConnectionEvent.

Displays AI Risk Analyst recommendation, Cybersecurity Threat Intelligence status,
complete Origin (Process Forensics), and Destination (Network / Domain / GeoIP / ASN) cards.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from gi.repository import Adw, GLib, Gtk, Pango


def _esc(text: str) -> str:
    return GLib.markup_escape_text(text)


def _make_pill(text: str, css_class: str) -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.add_css_class("pill-badge")
    lbl.add_css_class(css_class)
    lbl.set_valign(Gtk.Align.CENTER)
    return lbl


def _make_info_row(title: str, subtitle: str, selectable: bool = True, mono: bool = False) -> Adw.ActionRow:
    row = Adw.ActionRow()
    row.set_use_markup(False)
    row.set_title(title)
    row.set_subtitle(subtitle if subtitle else "—")
    row.set_subtitle_selectable(selectable)
    if mono:
        row.add_css_class("property")
    return row


def format_hostname_source(src: str | None) -> str:
    mapping = {
        "dns_cache": "DNS Query Cache",
        "tls_sni": "TLS SNI",
        "ptr": "Reverse DNS (PTR)",
    }
    if not src:
        return "IP Langsung (tanpa domain)"
    return mapping.get(src, src)


def format_risk_label(level: str) -> tuple[str, str]:
    if level == "high":
        return ("RISIKO TINGGI", "risk-high")
    if level == "medium":
        return ("RISIKO SEDANG", "risk-medium")
    return ("RISIKO RENDAH", "risk-low")


class EventDetailsView(Gtk.Box):
    """Comprehensive Threat Intel + AI Analyst + Origin + Destination panel."""

    def __init__(
        self,
        event: dict[str, Any],
        on_reanalyze_ai: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.set_margin_top(6)
        self.set_margin_bottom(6)
        self._event = event
        self._on_reanalyze_ai = on_reanalyze_ai
        self._ai_card_box: Optional[Gtk.Box] = None
        self._build(event)

    def update_ai_analysis(self, analysis: dict[str, Any]) -> None:
        """Dynamically refresh the AI Risk Analyst card when a fresh AI result arrives."""
        self._event["ai_analysis"] = analysis
        if self._ai_card_box is not None:
            self._populate_ai_card(self._ai_card_box, analysis)

    def _populate_ai_card(self, card: Gtk.Box, ai: Optional[dict[str, Any]]) -> None:
        for cls in ("ai-card", "ai-card-allow", "ai-card-deny"):
            card.remove_css_class(cls)

        child = card.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            card.remove(child)
            child = nxt

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)

        if ai:
            verdict = str(ai.get("verdict", "review")).lower()
            score = int(ai.get("risk_score", 50))
            provider = str(ai.get("provider", "local_heuristic"))
            model = str(ai.get("model", ""))
            cached = bool(ai.get("cached", False))

            if verdict == "allow":
                card.add_css_class("ai-card-allow")
                v_pill = _make_pill("✨ REKOMENDASI AI: AMAN (ALLOW)", "verdict-allow")
            elif verdict == "deny":
                card.add_css_class("ai-card-deny")
                v_pill = _make_pill("⚠ REKOMENDASI AI: BERBAHAYA (DENY)", "verdict-deny")
            else:
                card.add_css_class("ai-card")
                v_pill = _make_pill("✨ REKOMENDASI AI: PERLU TINJAUAN", "risk-medium")
            top.append(v_pill)

            score_css = "risk-low" if score <= 30 else ("risk-medium" if score < 75 else "risk-high")
            top.append(_make_pill(f"Skor Risiko: {score}/100", score_css))

            src_txt = f"Gemini ({model})" if provider == "gemini" else f"{model or 'Analis Lokal'}"
            if cached:
                src_txt += " • Cache"
            src_lbl = Gtk.Label(label=src_txt, xalign=1)
            src_lbl.set_hexpand(True)
            src_lbl.add_css_class("subtle-caption")
            top.append(src_lbl)
        else:
            card.add_css_class("ai-card")
            lbl = Gtk.Label(label="✨ AI Risk Analyst — Klik tombol untuk analisa mendalam", xalign=0)
            lbl.add_css_class("heading")
            lbl.set_hexpand(True)
            top.append(lbl)

        if self._on_reanalyze_ai is not None:
            btn = Gtk.Button(label="✨ Analisa AI")
            btn.add_css_class("flat")
            btn.set_tooltip_text("Minta analisis terbaru dari Gemini AI / Analis Lokal")
            btn.connect("clicked", self._on_click_reanalyze)
            top.append(btn)

        card.append(top)

        if ai:
            summary_lbl = Gtk.Label(label=str(ai.get("summary") or ""), xalign=0)
            summary_lbl.add_css_class("heading")
            summary_lbl.set_wrap(True)
            summary_lbl.set_selectable(True)
            card.append(summary_lbl)

            expl = str(ai.get("explanation") or "")
            if expl:
                expl_lbl = Gtk.Label(label=expl, xalign=0)
                expl_lbl.set_wrap(True)
                expl_lbl.set_selectable(True)
                card.append(expl_lbl)

    def _on_click_reanalyze(self, btn: Gtk.Button) -> None:
        if self._on_reanalyze_ai is not None:
            btn.set_sensitive(False)
            btn.set_label("Menganalisa...")
            self._on_reanalyze_ai(self._event)

    def _build(self, ev: dict[str, Any]) -> None:
        direction = ev.get("direction", "outbound")
        risk_level = ev.get("risk_level", "low")
        risk_reasons = ev.get("risk_reasons") or []
        proc = ev.get("process") or {}
        geo = ev.get("geo") or {}
        ti = ev.get("threat_intel") or {}
        ai = ev.get("ai_analysis")

        # --- Hero Banner: Direction, Risk Level & Headline ---
        hero_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        hero_box.add_css_class(f"alert-hero-{risk_level}")

        badges_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        if direction == "inbound":
            badges_row.append(_make_pill("↓ MASUK (INBOUND)", "dir-inbound"))
        else:
            badges_row.append(_make_pill("↑ KELUAR (OUTBOUND)", "dir-outbound"))

        risk_text, risk_css = format_risk_label(risk_level)
        badges_row.append(_make_pill(risk_text, risk_css))

        proto_str = f"{str(ev.get('protocol_name', 'tcp')).upper()} / IPv{ev.get('ip_version', 4)}"
        badges_row.append(_make_pill(proto_str, "dir-outbound"))

        if ti.get("matched"):
            badges_row.append(_make_pill("⛔ THREAT INTEL HIT", "pill-threat"))

        if proc.get("exe_deleted"):
            del_lbl = Gtk.Label(label="BINARY DIHAPUS!")
            del_lbl.add_css_class("deleted-flag")
            badges_row.append(del_lbl)

        hero_box.append(badges_row)

        app_name = proc.get("name") or "unknown"
        remote_ip = ev.get("src_ip") if direction == "inbound" else ev.get("dst_ip")
        host_display = ev.get("hostname") or remote_ip or "-"
        dst_port = ev.get("dst_port", 0)
        svc = ev.get("service_name")
        port_display = f"{dst_port} ({svc})" if svc else str(dst_port)

        if direction == "inbound":
            headline = f"{host_display}  →  {app_name} (port lokal {port_display})"
        else:
            headline = f"{app_name}  →  {host_display}:{port_display}"

        headline_lbl = Gtk.Label(label=headline, xalign=0)
        headline_lbl.add_css_class("title-3")
        headline_lbl.set_wrap(True)
        headline_lbl.set_selectable(True)
        hero_box.append(headline_lbl)

        if risk_reasons:
            reasons_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            for reason in risk_reasons:
                r_lbl = Gtk.Label(label=f"• {reason}", xalign=0)
                r_lbl.set_wrap(True)
                r_lbl.add_css_class("caption")
                reasons_box.append(r_lbl)
            hero_box.append(reasons_box)

        self.append(hero_box)

        # --- Threat Intelligence Banner ---
        ti_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        if ti.get("matched"):
            ti_box.add_css_class("threat-banner-hit")
            ti_title = Gtk.Label(
                label=f"⛔ DATABASE CYBERSECURITY: {ti.get('feed', 'Threat Intel')} — {ti.get('category', 'Malicious')}",
                xalign=0,
            )
            ti_title.add_css_class("heading")
            ti_title.set_wrap(True)
            ti_box.append(ti_title)

            ti_desc = Gtk.Label(label=str(ti.get("description") or ""), xalign=0)
            ti_desc.set_wrap(True)
            ti_box.append(ti_desc)
        else:
            ti_box.add_css_class("threat-banner-clean")
            clean_txt = ti.get("description") or "Bersih di database Threat Intelligence WatchDog"
            ti_lbl = Gtk.Label(label=f"🛡 Threat Intelligence: {clean_txt}", xalign=0)
            ti_lbl.set_wrap(True)
            ti_lbl.add_css_class("caption-heading")
            ti_box.append(ti_lbl)
        self.append(ti_box)

        # --- AI Risk Analyst Card ---
        self._ai_card_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self._populate_ai_card(self._ai_card_box, ai)
        self.append(self._ai_card_box)

        # --- Two-Column Responsive Layout: ORIGIN vs DESTINATION ---
        columns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        columns.set_homogeneous(True)

        # LEFT CARD: ASAL PERMINTAAN (Origin / Process Forensics)
        origin_group = Adw.PreferencesGroup()
        origin_group.set_title(_esc("Asal Permintaan (Origin & Proses)"))
        origin_group.set_description(_esc("Identitas proses lokal yang memulai atau menerima koneksi"))

        pid = proc.get("pid")
        ppid = proc.get("ppid")
        pid_text = f"PID {pid} (Parent PPID {ppid})" if pid is not None else "Tidak teridentifikasi (socket singkat / kernel)"
        origin_group.add(_make_info_row("Proses & PID", f"{app_name} — {pid_text}"))

        exe_path = proc.get("exe_path") or "(tidak tersedia)"
        if proc.get("exe_deleted"):
            exe_path += "  [DIHAPUS DARI DISK]"
        origin_group.add(_make_info_row("Path Executable", exe_path))

        pkg = proc.get("package_name") or "Tidak terdaftar di dpkg (binary eksternal / custom)"
        origin_group.add(_make_info_row("Paket Sistem (dpkg)", pkg))

        user_str = proc.get("username") or "unknown"
        uid = proc.get("uid")
        grp_str = proc.get("groupname") or "unknown"
        gid = proc.get("gid")
        ug_display = f"{user_str} (UID {uid}) / {grp_str} (GID {gid})" if uid is not None else f"{user_str} / {grp_str}"
        origin_group.add(_make_info_row("User & Group", ug_display))

        src_endpoint = f"{ev.get('src_ip', '-')}:{ev.get('src_port', 0)}"
        iface = ev.get("interface") or "-"
        origin_group.add(_make_info_row("Endpoint Sumber & Interface", f"{src_endpoint}  (iface: {iface})"))

        cwd = proc.get("cwd") or "—"
        origin_group.add(_make_info_row("Working Directory (CWD)", cwd))

        columns.append(origin_group)

        # RIGHT CARD: TUJUAN REQUEST (Destination / Remote Endpoint)
        dest_group = Adw.PreferencesGroup()
        dest_group.set_title(_esc("Tujuan Request (Destination & Jaringan)"))
        dest_group.set_description(_esc("Informasi host tujuan, layanan, lokasi geografis, dan pemilik IP"))

        domain_val = ev.get("hostname") or "(tidak ada domain — koneksi IP langsung)"
        host_src = format_hostname_source(ev.get("hostname_source"))
        dest_group.add(_make_info_row("Domain / Hostname", f"{domain_val}  [{host_src}]"))

        dst_endpoint = f"{ev.get('dst_ip', '-')}:{port_display}"
        dest_group.add(_make_info_row("IP & Port Tujuan", dst_endpoint))

        extra_dns_parts = []
        if ev.get("tls_sni"):
            extra_dns_parts.append(f"SNI: {ev['tls_sni']}")
        if ev.get("reverse_dns"):
            extra_dns_parts.append(f"PTR: {ev['reverse_dns']}")
        dest_group.add(
            _make_info_row(
                "TLS SNI / Reverse DNS",
                "  |  ".join(extra_dns_parts) if extra_dns_parts else "—",
            )
        )

        scope_str = geo.get("network_scope") or "Unknown"
        if geo.get("is_private"):
            loc_str = f"Jaringan Lokal — {scope_str}"
        else:
            loc_parts = [p for p in [geo.get("city"), geo.get("country"), geo.get("country_code")] if p]
            loc_str = ", ".join(loc_parts) if loc_parts else f"{scope_str} (GeoIP belum tersedia / offline)"
        dest_group.add(_make_info_row("Lokasi & Cakupan Jaringan", loc_str))

        org_parts = [p for p in [geo.get("org"), geo.get("isp")] if p]
        org_str = " / ".join(dict.fromkeys(org_parts)) if org_parts else "—"
        dest_group.add(_make_info_row("Organisasi / ISP", org_str))

        asn_str = geo.get("asn") or "—"
        dest_group.add(_make_info_row("ASN (Autonomous System)", asn_str))

        columns.append(dest_group)
        self.append(columns)

        # --- Forensics Details: Command Line, Process Ancestry, SHA-256 ---
        forensics_group = Adw.PreferencesGroup()
        forensics_group.set_title("Forensik Proses Mendalam")

        cmdline_list = proc.get("cmdline") or []
        cmdline_str = " ".join(cmdline_list) if cmdline_list else "(tidak tersedia)"
        cmd_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        cmd_box.set_margin_top(6)
        cmd_box.set_margin_bottom(6)

        cmd_title = Gtk.Label(label="Argumen Command Line", xalign=0)
        cmd_title.add_css_class("heading")
        cmd_box.append(cmd_title)

        cmd_lbl = Gtk.Label(label=cmdline_str, xalign=0)
        cmd_lbl.set_wrap(True)
        cmd_lbl.set_wrap_mode(Pango.WrapMode.CHAR)
        cmd_lbl.set_selectable(True)
        cmd_lbl.add_css_class("mono-box")
        cmd_box.append(cmd_lbl)

        ancestry = proc.get("ancestry") or []
        if ancestry:
            chain_parts = [f"{a.get('name')} ({a.get('pid')})" for a in reversed(ancestry)]
            chain_parts.append(f"{app_name} ({pid if pid is not None else '?'})")
            anc_text = "  →  ".join(chain_parts)
        else:
            anc_text = f"{app_name} (tidak ada info parent)"

        anc_title = Gtk.Label(label="Silsilah Proses (Parent Tree)", xalign=0)
        anc_title.add_css_class("heading")
        anc_title.set_margin_top(4)
        cmd_box.append(anc_title)

        anc_lbl = Gtk.Label(label=anc_text, xalign=0)
        anc_lbl.set_wrap(True)
        anc_lbl.set_selectable(True)
        anc_lbl.add_css_class("mono-box")
        cmd_box.append(anc_lbl)

        sha_val = proc.get("sha256") or "(tidak dapat dihitung / binary tidak terbaca)"
        sha_title = Gtk.Label(label="SHA-256 Binary Fingerprint", xalign=0)
        sha_title.add_css_class("heading")
        sha_title.set_margin_top(4)
        cmd_box.append(sha_title)

        sha_lbl = Gtk.Label(label=sha_val, xalign=0)
        sha_lbl.set_wrap(True)
        sha_lbl.set_wrap_mode(Pango.WrapMode.CHAR)
        sha_lbl.set_selectable(True)
        sha_lbl.add_css_class("mono-box")
        cmd_box.append(sha_lbl)

        forensics_group.add(cmd_box)
        self.append(forensics_group)
