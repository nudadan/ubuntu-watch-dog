//! Priority-ordered Firewall Rule Engine supporting granular scopes, wildcard domains,
//! directional filtering, and Once / UntilReboot / Always durations.

use chrono::Utc;
use uuid::Uuid;

use crate::models::{
    ConnectionEvent, Direction, FirewallRule, PromptDecision, RuleDirection, RuleDuration,
    RuleScope, Verdict,
};

pub struct RuleEngine {
    rules: Vec<FirewallRule>,
}

impl RuleEngine {
    pub fn new(initial_rules: Vec<FirewallRule>) -> Self {
        let mut engine = Self {
            rules: initial_rules,
        };
        engine.sort_rules();
        engine
    }

    pub fn list(&self) -> Vec<FirewallRule> {
        self.rules.clone()
    }

    pub fn active_count(&self) -> usize {
        self.rules.iter().filter(|r| r.enabled).count()
    }

    pub fn upsert(&mut self, rule: FirewallRule) {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self.sort_rules();
    }

    pub fn delete(&mut self, rule_id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != rule_id);
        self.rules.len() != before
    }

    pub fn toggle(&mut self, rule_id: &str, enabled: bool) -> Option<FirewallRule> {
        if let Some(r) = self.rules.iter_mut().find(|r| r.id == rule_id) {
            r.enabled = enabled;
            return Some(r.clone());
        }
        None
    }

    /// Evaluate an event against all enabled rules. Returns `(verdict, matched_rule_id)` and increments hit count.
    pub fn evaluate(&mut self, event: &ConnectionEvent) -> Option<(Verdict, String, FirewallRule)> {
        let now = Utc::now().timestamp();
        for rule in &mut self.rules {
            if !rule.enabled {
                continue;
            }
            if rule_matches(rule, event) {
                rule.hit_count += 1;
                rule.last_hit_at = Some(now);
                return Some((rule.action, rule.id.clone(), rule.clone()));
            }
        }
        None
    }

    fn sort_rules(&mut self) {
        self.rules.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| scope_specificity(b.scope).cmp(&scope_specificity(a.scope)))
                .then_with(|| {
                    // On exact tie, Deny wins over Allow for safety
                    let a_deny = matches!(a.action, Verdict::Deny);
                    let b_deny = matches!(b.action, Verdict::Deny);
                    b_deny.cmp(&a_deny)
                })
                .then_with(|| a.created_at.cmp(&b.created_at))
        });
    }
}

fn scope_specificity(scope: RuleScope) -> u8 {
    match scope {
        RuleScope::Custom => 7,
        RuleScope::AppHostPort => 6,
        RuleScope::AppHost => 5,
        RuleScope::HostPort => 4,
        RuleScope::AppOnly => 3,
        RuleScope::HostOnly => 2,
        RuleScope::PortOnly => 1,
    }
}

pub fn rule_matches(rule: &FirewallRule, ev: &ConnectionEvent) -> bool {
    // Direction check
    match (rule.direction, ev.direction) {
        (RuleDirection::Outbound, Direction::Inbound) => return false,
        (RuleDirection::Inbound, Direction::Outbound) => return false,
        _ => {}
    }

    // Protocol check
    if let Some(ref proto) = rule.protocol {
        if !proto.is_empty() && !proto.eq_ignore_ascii_case(&ev.protocol_name) {
            return false;
        }
    }

    // Executable path check
    if let Some(ref exe) = rule.exe_path {
        if !exe.is_empty() && ev.process.exe_path != *exe {
            return false;
        }
    } else if let Some(ref pname) = rule.process_name {
        if !pname.is_empty() && ev.process.name != *pname {
            return false;
        }
    }

    // UID check
    if let Some(uid) = rule.uid {
        if ev.process.uid != Some(uid) {
            return false;
        }
    }

    // Remote peer IP depends on direction: Outbound -> dst_ip, Inbound -> src_ip
    let remote_ip = match ev.direction {
        Direction::Outbound => ev.dst_ip.as_str(),
        Direction::Inbound => ev.src_ip.as_str(),
    };

    // Destination/Remote host check (supports wildcard like *.github.com)
    if let Some(ref want_host) = rule.dest_host {
        if !want_host.is_empty() {
            let candidates = [
                ev.hostname.as_deref(),
                ev.tls_sni.as_deref(),
                ev.reverse_dns.as_deref(),
                Some(remote_ip),
            ];
            let matched = candidates
                .into_iter()
                .flatten()
                .any(|cand| host_matches_pattern(want_host, cand));
            if !matched {
                return false;
            }
        }
    }

    if let Some(ref want_ip) = rule.dest_ip {
        if !want_ip.is_empty() && remote_ip != want_ip {
            return false;
        }
    }

    // Port check (for both Outbound & Inbound, dst_port is the target/service port!)
    if let Some(want_port) = rule.dest_port {
        if ev.dst_port != want_port {
            return false;
        }
    }

    true
}

pub fn host_matches_pattern(pattern: &str, candidate: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    let c = candidate.trim().to_lowercase();
    if p == c {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return c == suffix || c.ends_with(&format!(".{suffix}"));
    }
    false
}

/// Construct a new `FirewallRule` from a user's interactive prompt decision.
pub fn build_rule_from_decision(
    ev: &ConnectionEvent,
    decision: &PromptDecision,
) -> Option<FirewallRule> {
    if decision.duration == RuleDuration::Once {
        return None;
    }

    let remote_ip = match ev.direction {
        Direction::Outbound => ev.dst_ip.clone(),
        Direction::Inbound => ev.src_ip.clone(),
    };
    let target_host = ev
        .hostname
        .clone()
        .or_else(|| ev.tls_sni.clone())
        .unwrap_or_else(|| remote_ip.clone());

    let app_label = if !ev.process.name.is_empty() {
        ev.process.name.clone()
    } else {
        "unknown".to_string()
    };

    let exe_opt = if !ev.process.exe_path.is_empty() {
        Some(ev.process.exe_path.clone())
    } else {
        None
    };
    let pname_opt = if exe_opt.is_none() && !ev.process.name.is_empty() {
        Some(ev.process.name.clone())
    } else {
        None
    };

    let mut exe_path = None;
    let mut process_name = None;
    let mut dest_host = None;
    let mut dest_ip = None;
    let mut dest_port = None;
    let mut protocol = None;

    match decision.scope {
        RuleScope::AppHostPort => {
            exe_path = exe_opt;
            process_name = pname_opt;
            dest_host = Some(target_host.clone());
            dest_port = Some(ev.dst_port);
            protocol = Some(ev.protocol_name.clone());
        }
        RuleScope::AppHost => {
            exe_path = exe_opt;
            process_name = pname_opt;
            dest_host = Some(target_host.clone());
        }
        RuleScope::AppOnly => {
            exe_path = exe_opt;
            process_name = pname_opt;
        }
        RuleScope::HostPort => {
            dest_host = Some(target_host.clone());
            dest_port = Some(ev.dst_port);
            protocol = Some(ev.protocol_name.clone());
        }
        RuleScope::HostOnly => {
            dest_host = Some(target_host.clone());
        }
        RuleScope::PortOnly => {
            dest_port = Some(ev.dst_port);
            protocol = Some(ev.protocol_name.clone());
        }
        RuleScope::Custom => {
            exe_path = exe_opt;
            process_name = pname_opt;
            dest_ip = Some(remote_ip.clone());
            dest_port = Some(ev.dst_port);
            protocol = Some(ev.protocol_name.clone());
        }
    }

    let action_word = match decision.action {
        Verdict::Allow => "Allow",
        Verdict::Deny => "Deny",
    };
    let dir_arrow = match ev.direction {
        Direction::Outbound => "→",
        Direction::Inbound => "←",
    };
    let default_name = match decision.scope {
        RuleScope::AppHostPort => {
            format!("{action_word} {app_label} {dir_arrow} {target_host}:{}", ev.dst_port)
        }
        RuleScope::AppHost => format!("{action_word} {app_label} {dir_arrow} {target_host}"),
        RuleScope::AppOnly => format!("{action_word} {app_label} (semua tujuan)"),
        RuleScope::HostPort => {
            format!("{action_word} * {dir_arrow} {target_host}:{}", ev.dst_port)
        }
        RuleScope::HostOnly => format!("{action_word} * {dir_arrow} {target_host}"),
        RuleScope::PortOnly => {
            format!("{action_word} * port {}/{}", ev.dst_port, ev.protocol_name)
        }
        RuleScope::Custom => {
            format!("{action_word} {app_label} {dir_arrow} {remote_ip}:{}", ev.dst_port)
        }
    };

    let direction = decision.direction.unwrap_or(match ev.direction {
        Direction::Outbound => RuleDirection::Outbound,
        Direction::Inbound => RuleDirection::Inbound,
    });

    let now = Utc::now().timestamp();
    Some(FirewallRule {
        id: Uuid::new_v4().to_string(),
        name: decision
            .custom_rule_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_name),
        enabled: true,
        action: decision.action,
        duration: decision.duration,
        direction,
        scope: decision.scope,
        exe_path,
        process_name,
        dest_host,
        dest_ip,
        dest_port,
        protocol,
        uid: None,
        priority: 100,
        created_at: now,
        hit_count: 1,
        last_hit_at: Some(now),
        notes: format!("Dibuat dari prompt ({})", ev.timestamp_iso),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{GeoInfo, ProcessInfo, Protocol, RiskLevel};

    fn sample_event(exe: &str, host: Option<&str>, dst_ip: &str, port: u16) -> ConnectionEvent {
        ConnectionEvent {
            id: "1".into(),
            timestamp: 1000,
            timestamp_iso: "2026-12-31T00:00:00Z".into(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            protocol_name: "tcp".into(),
            ip_version: 4,
            src_ip: "192.168.1.5".into(),
            src_port: 50000,
            dst_ip: dst_ip.into(),
            dst_port: port,
            interface: "wlp0s20f3".into(),
            service_name: Some("https".into()),
            hostname: host.map(|s| s.to_string()),
            hostname_source: Some("dns_cache".into()),
            tls_sni: None,
            reverse_dns: None,
            geo: GeoInfo::default(),
            process: ProcessInfo {
                pid: Some(1234),
                name: "firefox".into(),
                exe_path: exe.into(),
                uid: Some(1000),
                ..Default::default()
            },
            risk_level: RiskLevel::Low,
            risk_reasons: vec![],
            threat_intel: Default::default(),
            ai_analysis: None,
            verdict: Verdict::Allow,
            verdict_reason: String::new(),
            matched_rule_id: None,
            packet_len: 60,
        }
    }

    #[test]
    fn test_wildcard_and_specificity_priority() {
        let allow_app = FirewallRule {
            id: "allow-ff".into(),
            name: "Allow firefox all".into(),
            enabled: true,
            action: Verdict::Allow,
            duration: RuleDuration::Always,
            direction: RuleDirection::Outbound,
            scope: RuleScope::AppOnly,
            exe_path: Some("/usr/bin/firefox".into()),
            process_name: None,
            dest_host: None,
            dest_ip: None,
            dest_port: None,
            protocol: None,
            uid: None,
            priority: 100,
            created_at: 1,
            hit_count: 0,
            last_hit_at: None,
            notes: String::new(),
        };

        let deny_tracker = FirewallRule {
            id: "deny-tracker".into(),
            name: "Deny firefox tracker".into(),
            enabled: true,
            action: Verdict::Deny,
            duration: RuleDuration::Always,
            direction: RuleDirection::Outbound,
            scope: RuleScope::AppHost,
            exe_path: Some("/usr/bin/firefox".into()),
            process_name: None,
            dest_host: Some("*.tracker.example".into()),
            dest_ip: None,
            dest_port: None,
            protocol: None,
            uid: None,
            priority: 100,
            created_at: 2,
            hit_count: 0,
            last_hit_at: None,
            notes: String::new(),
        };

        let mut engine = RuleEngine::new(vec![allow_app, deny_tracker]);

        let ev_ok = sample_event("/usr/bin/firefox", Some("github.com"), "140.82.121.4", 443);
        let (v1, id1, _) = engine.evaluate(&ev_ok).expect("should match allow-ff");
        assert_eq!(v1, Verdict::Allow);
        assert_eq!(id1, "allow-ff");

        let ev_bad = sample_event(
            "/usr/bin/firefox",
            Some("ads.tracker.example"),
            "1.2.3.4",
            443,
        );
        let (v2, id2, _) = engine.evaluate(&ev_bad).expect("should match deny-tracker");
        assert_eq!(v2, Verdict::Deny);
        assert_eq!(id2, "deny-tracker");
    }
}
