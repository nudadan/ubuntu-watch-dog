//! Smart Pre-Approval & Triage Policy for WatchDog v2 (Auto-Pilot & Smart Guard).
//!
//! Reduces alert fatigue for non-technical users by automatically approving verified
//! low-risk OS services, trusted system packages, and harmless local LAN discovery noise,
//! while strictly blocking confirmed Threat Intelligence matches and escalating ambiguous
//! or high-risk connections to AI analysis / user confirmation.

use crate::models::{ConnectionEvent, Direction, Protocol, RiskLevel};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriageOutcome {
    /// Confirmed Threat Intelligence match — candidate for immediate Auto-Block.
    ThreatDetected(String),
    /// Verified low-risk traffic — safe to auto-pre-approve in AutoPilot / SmartGuard.
    AutoPreApprove(String),
    /// Medium / unfamiliar traffic — run AI Risk Analyst (AutoPilot) or ask user (SmartGuard).
    NeedsAiOrReview,
    /// High-risk anomaly — MUST NOT be auto-approved; escalate to urgent user review.
    MustPromptUser,
}

const TRUSTED_OS_EXES: &[&str] = &[
    "/usr/lib/systemd/systemd-resolved",
    "/usr/sbin/chronyd",
    "/usr/sbin/NetworkManager",
    "/usr/sbin/avahi-daemon",
    "/usr/lib/snapd/snapd",
    "/usr/sbin/cupsd",
    "/usr/sbin/cups-browsed",
    "/usr/lib/systemd/systemd-timesyncd",
];

const TRUSTED_APP_NAMES: &[&str] = &[
    "firefox",
    "chrome",
    "chromium",
    "brave",
    "code",
    "antigravity",
    "language_server",
    "rclone",
    "apt",
    "apt-get",
    "dpkg",
    "snapd",
    "systemd-resolve",
    "chronyd",
    "NetworkManager",
    "avahi-daemon",
    "spotify",
    "telegram-desktop",
    "slack",
    "discord",
];

const TRUSTED_DOMAIN_SUFFIXES: &[&str] = &[
    "googleapis.com",
    "google.com",
    "gstatic.com",
    "googleusercontent.com",
    "1e100.net",
    "goog",
    "ubuntu.com",
    "canonical.com",
    "snapcraft.io",
    "mozilla.org",
    "mozilla.com",
    "mozilla.net",
    "fastly.net",
    "github.com",
    "githubusercontent.com",
    "cloudflare.com",
    "whatsapp.net",
];

pub fn triage_event(event: &ConnectionEvent) -> TriageOutcome {
    // 0. Confirmed Threat Intelligence hit ALWAYS takes highest priority
    if event.threat_intel.matched {
        return TriageOutcome::ThreatDetected(format!(
            "threat_intel:{} ({})",
            event.threat_intel.feed, event.threat_intel.category
        ));
    }

    // 1. High-risk signals MUST ALWAYS be reviewed by the user (never auto-approved)
    if event.risk_level == RiskLevel::High || event.process.exe_deleted {
        return TriageOutcome::MustPromptUser;
    }

    // 2. Inbound connections from Public Internet ALWAYS need user review
    if event.direction == Direction::Inbound && !event.geo.is_private {
        return TriageOutcome::MustPromptUser;
    }

    // 3. Verified OS core daemons (DNS, NTP, DHCP, mDNS, Snap)
    if TRUSTED_OS_EXES.contains(&event.process.exe_path.as_str()) {
        return TriageOutcome::AutoPreApprove(format!(
            "auto_verified_os:{}",
            event.process.name
        ));
    }

    // 4. Harmless Local LAN discovery / multicast / DHCP / IGMP noise (Private LAN only!)
    if event.geo.is_private {
        if matches!(event.protocol, Protocol::Other(2)) {
            return TriageOutcome::AutoPreApprove("auto_lan_igmp".to_string());
        }
        if event.protocol == Protocol::Udp
            && matches!(event.dst_port, 53 | 67 | 68 | 546 | 547 | 1900 | 3289 | 5353)
        {
            return TriageOutcome::AutoPreApprove(format!(
                "auto_lan_discovery:udp/{}",
                event.dst_port
            ));
        }
    }

    // 5. Verified Low-Risk Outbound connections from dpkg-verified or trusted desktop apps
    if event.direction == Direction::Outbound && event.risk_level == RiskLevel::Low {
        let is_standard_port = matches!(event.dst_port, 53 | 80 | 123 | 443 | 853 | 3478 | 19302);
        let is_verified_pkg = event.process.package_name.is_some();
        let is_trusted_app = TRUSTED_APP_NAMES.contains(&event.process.name.as_str())
            || event.process.exe_path.starts_with("/usr/bin/")
            || event.process.exe_path.starts_with("/usr/lib/")
            || event.process.exe_path.starts_with("/snap/")
            || event.process.exe_path.starts_with("/opt/google/");
        let is_trusted_domain = event
            .hostname
            .as_deref()
            .map(matches_trusted_domain)
            .unwrap_or(false);

        if (is_verified_pkg || is_trusted_app) && (is_standard_port || event.geo.is_private) {
            if is_trusted_domain || event.geo.is_private || is_verified_pkg {
                return TriageOutcome::AutoPreApprove(format!(
                    "auto_verified_low_risk:{}",
                    event.process.name
                ));
            }
        }
    }

    TriageOutcome::NeedsAiOrReview
}

fn matches_trusted_domain(host: &str) -> bool {
    let h = host.trim().to_lowercase();
    TRUSTED_DOMAIN_SUFFIXES
        .iter()
        .any(|suf| h == *suf || h.ends_with(&format!(".{suf}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{GeoInfo, ProcessInfo, ThreatIntelMatch, Verdict};

    fn make_ev() -> ConnectionEvent {
        ConnectionEvent {
            id: "1".into(),
            timestamp: 1,
            timestamp_iso: "2026-12-31T00:00:00Z".into(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            protocol_name: "tcp".into(),
            ip_version: 4,
            src_ip: "192.168.1.100".into(),
            src_port: 50000,
            dst_ip: "142.251.151.13".into(),
            dst_port: 443,
            interface: "wlp193s0".into(),
            service_name: Some("https".into()),
            hostname: Some("www.googleapis.com".into()),
            hostname_source: Some("dns_cache".into()),
            tls_sni: None,
            reverse_dns: None,
            geo: GeoInfo {
                ip: "142.251.151.13".into(),
                is_private: false,
                network_scope: "Public Internet".into(),
                ..Default::default()
            },
            process: ProcessInfo {
                pid: Some(123),
                name: "chrome".into(),
                exe_path: "/opt/google/chrome/chrome".into(),
                package_name: Some("google-chrome-stable".into()),
                ..Default::default()
            },
            risk_level: RiskLevel::Low,
            risk_reasons: vec![],
            threat_intel: ThreatIntelMatch::default(),
            ai_analysis: None,
            verdict: Verdict::Allow,
            verdict_reason: String::new(),
            matched_rule_id: None,
            packet_len: 60,
        }
    }

    #[test]
    fn test_triage_verified_low_risk_and_threat_hit() {
        let ev = make_ev();
        assert!(matches!(triage_event(&ev), TriageOutcome::AutoPreApprove(_)));

        let mut bad = make_ev();
        bad.threat_intel = ThreatIntelMatch {
            matched: true,
            feed: "Abuse.ch Feodo C2".into(),
            category: "Botnet C2".into(),
            indicator: "198.51.100.66".into(),
            severity: "critical".into(),
            description: "hit".into(),
        };
        assert!(matches!(triage_event(&bad), TriageOutcome::ThreatDetected(_)));
    }
}
