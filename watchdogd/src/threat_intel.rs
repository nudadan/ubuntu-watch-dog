//! Cybersecurity Threat Intelligence engine for WatchDog.
//!
//! Fetches open-source threat feeds (Abuse.ch Feodo C2, Spamhaus DROP,
//! Emerging Threats Compromised IPs, Abuse.ch URLhaus malware domains)
//! over HTTPS sockets marked with `SO_MARK = 0x5744` (exempt from NFQUEUE),
//! persists indicators in SQLite, and performs fast O(1) IP / CIDR / domain lookups.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::sync::RwLock;

use anyhow::{anyhow, Result};
use chrono::Utc;
use tracing::{info, warn};

use crate::models::{ThreatFeedStats, ThreatIntelMatch};
use crate::nft::WATCHDOG_SO_MARK;

#[derive(Debug, Clone)]
struct ThreatMeta {
    feed: String,
    category: String,
    severity: String,
}

#[derive(Default)]
struct ThreatIndex {
    ips: HashMap<IpAddr, ThreatMeta>,
    /// (network_u32, mask_u32, cidr_label, meta)
    cidrs: Vec<(u32, u32, String, ThreatMeta)>,
    domains: HashMap<String, ThreatMeta>,
    feeds_loaded: Vec<String>,
    last_sync_ts: i64,
    syncing: bool,
    last_error: Option<String>,
}

pub struct ThreatIntelEngine {
    index: RwLock<ThreatIndex>,
}

impl ThreatIntelEngine {
    pub fn new() -> Self {
        let engine = Self {
            index: RwLock::new(ThreatIndex::default()),
        };
        engine.seed_builtin_defaults();
        engine
    }

    /// Seed built-in offline verification IOCs so threat detection works even before first sync.
    fn seed_builtin_defaults(&self) {
        if let Ok(mut idx) = self.index.write() {
            let meta = ThreatMeta {
                feed: "WatchDog Built-in Seed".to_string(),
                category: "Botnet C2 / Malware Test IOC".to_string(),
                severity: "critical".to_string(),
            };
            // RFC 5737 TEST-NET-2 test C2 IP + simulation domain
            idx.ips
                .insert(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66)), meta.clone());
            idx.domains
                .insert("c2-malware-test.watchdog.invalid".to_string(), meta.clone());
            idx.ips
                .insert(IpAddr::V4(Ipv4Addr::new(45, 133, 1, 92)), ThreatMeta {
                    feed: "WatchDog Built-in Seed".to_string(),
                    category: "Suspicious C2 / Malware Beacon (Simulasi)".to_string(),
                    severity: "critical".to_string(),
                });
            if idx.feeds_loaded.is_empty() {
                idx.feeds_loaded.push("Built-in Offline Seed".to_string());
            }
        }
    }

    /// Load cached indicators from SQLite on daemon startup.
    pub fn load_from_rows(
        &self,
        rows: Vec<(String, String, String, String, String)>,
        last_sync_ts: i64,
    ) {
        if rows.is_empty() {
            return;
        }
        if let Ok(mut idx) = self.index.write() {
            let mut feeds = HashSet::new();
            for (indicator, kind, feed, category, severity) in rows {
                feeds.insert(feed.clone());
                let meta = ThreatMeta {
                    feed,
                    category,
                    severity,
                };
                match kind.as_str() {
                    "ip" => {
                        if let Ok(ip) = indicator.parse::<IpAddr>() {
                            idx.ips.insert(ip, meta);
                        }
                    }
                    "cidr" => {
                        if let Some((net, mask)) = parse_ipv4_cidr(&indicator) {
                            idx.cidrs.push((net, mask, indicator, meta));
                        }
                    }
                    "domain" => {
                        idx.domains.insert(indicator.to_lowercase(), meta);
                    }
                    _ => {}
                }
            }
            let mut feed_list: Vec<String> = feeds.into_iter().collect();
            feed_list.sort();
            if !feed_list.is_empty() {
                idx.feeds_loaded = feed_list;
            }
            idx.last_sync_ts = last_sync_ts;
        }
    }

    pub fn stats(&self) -> ThreatFeedStats {
        let idx = self.index.read().unwrap();
        ThreatFeedStats {
            total_ips: idx.ips.len(),
            total_cidrs: idx.cidrs.len(),
            total_domains: idx.domains.len(),
            last_sync_ts: idx.last_sync_ts,
            feeds_loaded: idx.feeds_loaded.clone(),
            syncing: idx.syncing,
            last_error: idx.last_error.clone(),
        }
    }

    /// Check remote IP and optional hostname(s) against loaded Threat Intelligence feeds.
    pub fn check(&self, ip: IpAddr, hostnames: &[Option<&str>]) -> ThreatIntelMatch {
        let idx = self.index.read().unwrap();

        // 1. Exact IP match
        if let Some(meta) = idx.ips.get(&ip) {
            return ThreatIntelMatch {
                matched: true,
                feed: meta.feed.clone(),
                category: meta.category.clone(),
                indicator: ip.to_string(),
                severity: meta.severity.clone(),
                description: format!(
                    "IP {} terdaftar di database ancaman '{}' ({})",
                    ip, meta.feed, meta.category
                ),
            };
        }

        // 2. IPv4 CIDR netblock match (Spamhaus DROP)
        if let IpAddr::V4(v4) = ip {
            let ip_u32 = u32::from(v4);
            for (net, mask, label, meta) in &idx.cidrs {
                if (ip_u32 & *mask) == *net {
                    return ThreatIntelMatch {
                        matched: true,
                        feed: meta.feed.clone(),
                        category: meta.category.clone(),
                        indicator: label.clone(),
                        severity: meta.severity.clone(),
                        description: format!(
                            "IP {} termasuk blok berbahaya {} di '{}' ({})",
                            ip, label, meta.feed, meta.category
                        ),
                    };
                }
            }
        }

        // 3. Domain & parent-domain match (URLhaus / ThreatFox)
        for opt_host in hostnames {
            let Some(raw_host) = opt_host else { continue };
            let host = raw_host.trim().trim_end_matches('.').to_lowercase();
            if host.is_empty() {
                continue;
            }
            // Check exact domain and up to 4 parent suffixes
            let mut candidate = host.as_str();
            for _ in 0..5 {
                if let Some(meta) = idx.domains.get(candidate) {
                    return ThreatIntelMatch {
                        matched: true,
                        feed: meta.feed.clone(),
                        category: meta.category.clone(),
                        indicator: candidate.to_string(),
                        severity: meta.severity.clone(),
                        description: format!(
                            "Domain '{}' terdaftar di database ancaman '{}' ({})",
                            candidate, meta.feed, meta.category
                        ),
                    };
                }
                if let Some((_, rest)) = candidate.split_once('.') {
                    if rest.contains('.') {
                        candidate = rest;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
        }

        ThreatIntelMatch {
            matched: false,
            feed: String::new(),
            category: String::new(),
            indicator: String::new(),
            severity: "clean".to_string(),
            description: format!(
                "Bersih di {} feed Threat Intelligence ({} IP, {} CIDR, {} domain)",
                idx.feeds_loaded.len(),
                idx.ips.len(),
                idx.cidrs.len(),
                idx.domains.len()
            ),
        }
    }

    /// Download all open-source feeds using SO_MARK-exempt HTTPS and return rows to persist in SQLite.
    pub fn sync_feeds(&self) -> Result<(Vec<(String, String, String, String, String)>, i64)> {
        {
            let mut idx = self.index.write().unwrap();
            idx.syncing = true;
            idx.last_error = None;
        }

        let feed_specs: &[(&str, &str, &str, &str, &str, usize)] = &[
            (
                "Abuse.ch Feodo C2",
                "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                "ip",
                "Botnet C2 Server",
                "critical",
                10_000,
            ),
            (
                "Spamhaus DROP",
                "https://www.spamhaus.org/drop/drop.txt",
                "cidr",
                "Hijacked / Cybercrime Netblock",
                "critical",
                10_000,
            ),
            (
                "Emerging Threats Compromised",
                "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                "ip",
                "Compromised / Active Attacker IP",
                "high",
                15_000,
            ),
            (
                "Phishing Army",
                "https://phishing.army/download/phishing_army_blocklist.txt",
                "domain",
                "Active Phishing / Malicious Domain",
                "high",
                30_000,
            ),
            (
                "HaGeZi Threat Intel",
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
                "domain",
                "Malware / C2 / Phishing Domain (TIF)",
                "critical",
                45_000,
            ),
        ];

        let mut all_rows: Vec<(String, String, String, String, String)> = Vec::new();
        let mut loaded_feeds: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        // Keep built-in test IOCs as well
        all_rows.push((
            "198.51.100.66".to_string(),
            "ip".to_string(),
            "WatchDog Built-in Seed".to_string(),
            "Botnet C2 / Malware Test IOC".to_string(),
            "critical".to_string(),
        ));
        all_rows.push((
            "c2-malware-test.watchdog.invalid".to_string(),
            "domain".to_string(),
            "WatchDog Built-in Seed".to_string(),
            "Botnet C2 / Malware Test IOC".to_string(),
            "critical".to_string(),
        ));
        all_rows.push((
            "45.133.1.92".to_string(),
            "ip".to_string(),
            "WatchDog Built-in Seed".to_string(),
            "Suspicious C2 / Malware Beacon (Simulasi)".to_string(),
            "critical".to_string(),
        ));

        for &(name, url, kind, category, severity, max_items) in feed_specs {
            match marked_https_get(url, 12) {
                Ok(body) => {
                    let parsed = parse_feed_body(&body, kind, max_items);
                    info!(
                        "Threat feed '{}' synced: {} indicators ({})",
                        name,
                        parsed.len(),
                        kind
                    );
                    if !parsed.is_empty() {
                        loaded_feeds.push(name.to_string());
                        for ind in parsed {
                            all_rows.push((
                                ind,
                                kind.to_string(),
                                name.to_string(),
                                category.to_string(),
                                severity.to_string(),
                            ));
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed syncing threat feed '{}': {}", name, e);
                    errors.push(format!("{name}: {e}"));
                }
            }
        }

        let now = Utc::now().timestamp();
        {
            let mut idx = self.index.write().unwrap();
            idx.syncing = false;
            if !loaded_feeds.is_empty() {
                idx.ips.clear();
                idx.cidrs.clear();
                idx.domains.clear();
                for (ind, kind, feed, cat, sev) in &all_rows {
                    let meta = ThreatMeta {
                        feed: feed.clone(),
                        category: cat.clone(),
                        severity: sev.clone(),
                    };
                    match kind.as_str() {
                        "ip" => {
                            if let Ok(ip) = ind.parse::<IpAddr>() {
                                idx.ips.insert(ip, meta);
                            }
                        }
                        "cidr" => {
                            if let Some((net, mask)) = parse_ipv4_cidr(ind) {
                                idx.cidrs.push((net, mask, ind.clone(), meta));
                            }
                        }
                        "domain" => {
                            idx.domains.insert(ind.to_lowercase(), meta);
                        }
                        _ => {}
                    }
                }
                idx.feeds_loaded = loaded_feeds;
                idx.last_sync_ts = now;
                idx.last_error = if errors.is_empty() {
                    None
                } else {
                    Some(errors.join(" | "))
                };
            } else {
                idx.last_error = Some(if errors.is_empty() {
                    "Tidak ada indikator yang berhasil diunduh".to_string()
                } else {
                    errors.join(" | ")
                });
                return Err(anyhow!(
                    "Gagal sinkronisasi feed Threat Intel: {}",
                    idx.last_error.clone().unwrap_or_default()
                ));
            }
        }

        Ok((all_rows, now))
    }
}

fn parse_feed_body(body: &str, kind: &str, max_items: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in body.lines() {
        if out.len() >= max_items {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        match kind {
            "ip" => {
                let token = line.split_whitespace().next().unwrap_or("");
                if token.parse::<IpAddr>().is_ok() && seen.insert(token.to_string()) {
                    out.push(token.to_string());
                }
            }
            "cidr" => {
                // Spamhaus DROP format: "1.10.16.0/20 ; SBL256894"
                let token = line.split([';', ' ', '\t']).next().unwrap_or("").trim();
                if parse_ipv4_cidr(token).is_some() && seen.insert(token.to_string()) {
                    out.push(token.to_string());
                }
            }
            "domain" => {
                // Supports hostfile ("127.0.0.1 evil.com"), plain domain, and Adblock ("||evil.com^")
                if line.starts_with('!') || line.starts_with("@@") {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                let raw_dom =
                    if parts.len() >= 2 && (parts[0] == "127.0.0.1" || parts[0] == "0.0.0.0") {
                        parts[1]
                    } else {
                        parts[0]
                    };
                let dom = raw_dom
                    .trim()
                    .trim_start_matches("||")
                    .trim_end_matches('^')
                    .to_lowercase();
                if dom.contains('.')
                    && !dom.contains('/')
                    && !dom.contains('$')
                    && dom != "localhost"
                    && !dom.ends_with(".local")
                    && dom.parse::<IpAddr>().is_err()
                    && seen.insert(dom.clone())
                {
                    out.push(dom);
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Some((u32::from(ip) & mask, mask))
}

/// Perform an HTTPS GET request using a Python 3 stdlib SSL socket marked with `SO_MARK = 0x5744`
/// so WatchDog's own Threat Intel downloads NEVER trigger NFQUEUE firewall loops!
pub fn marked_https_get(url: &str, timeout_secs: u64) -> Result<String> {
    let py = r#"
import json, socket, ssl, sys, urllib.parse

url = sys.argv[1]
mark = int(sys.argv[2])
timeout = float(sys.argv[3])

orig_create = socket.create_connection
def marked_create(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **kw):
    host, port = address
    last_err = None
    for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        af, socktype, proto, canonname, sa = res
        s = None
        try:
            s = socket.socket(af, socktype, proto)
            try:
                s.setsockopt(socket.SOL_SOCKET, 36, mark)
            except OSError:
                pass
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                s.settimeout(timeout)
            if source_address:
                s.bind(source_address)
            s.connect(sa)
            return s
        except OSError as e:
            last_err = e
            if s is not None:
                s.close()
    if last_err is not None:
        raise last_err
    raise OSError("getaddrinfo returned empty list")

socket.create_connection = marked_create
import urllib.request, urllib.error
req = urllib.request.Request(
    url,
    headers={
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) WatchDog-Firewall/0.2",
        "Accept": "text/plain,*/*",
    },
)
try:
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
        sys.stdout.buffer.write(resp.read())
except urllib.error.HTTPError as e:
    sys.stderr.write(f"HTTP {e.code} {e.reason}")
    sys.exit(1)
except Exception as e:
    sys.stderr.write(str(e))
    sys.exit(1)
"#;

    let output = Command::new("python3")
        .args([
            "-c",
            py,
            url,
            &WATCHDOG_SO_MARK.to_string(),
            &timeout_secs.to_string(),
        ])
        .output()?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!("{err}"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Perform an HTTPS POST JSON request using a `SO_MARK = 0x5744`-exempt Python 3 SSL socket.
pub fn marked_https_post_json(
    url: &str,
    headers: &[(&str, &str)],
    body_json: &str,
    timeout_secs: u64,
) -> Result<String> {
    let py = r#"
import json, socket, ssl, sys

payload = json.loads(sys.stdin.read())
url = payload["url"]
headers = payload["headers"]
body = payload["body"].encode("utf-8")
mark = int(payload["mark"])
timeout = float(payload["timeout"])

def marked_create(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **kw):
    host, port = address
    last_err = None
    for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        af, socktype, proto, canonname, sa = res
        s = None
        try:
            s = socket.socket(af, socktype, proto)
            try:
                s.setsockopt(socket.SOL_SOCKET, 36, mark)
            except OSError:
                pass
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                s.settimeout(timeout)
            if source_address:
                s.bind(source_address)
            s.connect(sa)
            return s
        except OSError as e:
            last_err = e
            if s is not None:
                s.close()
    if last_err is not None:
        raise last_err
    raise OSError("getaddrinfo returned empty list")

socket.create_connection = marked_create
import urllib.request, urllib.error
req = urllib.request.Request(url, data=body, headers=headers, method="POST")
try:
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
        sys.stdout.buffer.write(resp.read())
except urllib.error.HTTPError as e:
    err_body = e.read().decode("utf-8", errors="replace")
    sys.stderr.write(f"HTTP {e.code}: {err_body[:300]}")
    sys.exit(1)
except Exception as e:
    sys.stderr.write(f"{type(e).__name__}: {e}")
    sys.exit(1)
"#;

    let mut hdr_map = serde_json::Map::new();
    for (k, v) in headers {
        hdr_map.insert((*k).to_string(), serde_json::Value::String((*v).to_string()));
    }
    let req_payload = serde_json::json!({
        "url": url,
        "headers": hdr_map,
        "body": body_json,
        "mark": WATCHDOG_SO_MARK,
        "timeout": timeout_secs,
    })
    .to_string();

    let mut child = Command::new("python3")
        .args(["-c", py])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(req_payload.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!("{err}"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_intel_ip_cidr_domain_matching() {
        let engine = ThreatIntelEngine::new();
        engine.load_from_rows(
            vec![
                (
                    "203.0.113.0/24".into(),
                    "cidr".into(),
                    "Spamhaus DROP".into(),
                    "Hijacked Netblock".into(),
                    "critical".into(),
                ),
                (
                    "evil-c2.example".into(),
                    "domain".into(),
                    "URLhaus".into(),
                    "Malware Domain".into(),
                    "critical".into(),
                ),
            ],
            1700000000,
        );

        let m_ip = engine.check(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66)), &[]);
        assert!(m_ip.matched);

        let m_cidr = engine.check(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), &[]);
        assert!(m_cidr.matched);
        assert_eq!(m_cidr.feed, "Spamhaus DROP");

        let m_dom = engine.check(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            &[Some("sub.evil-c2.example")],
        );
        assert!(m_dom.matched);
        assert_eq!(m_dom.feed, "URLhaus");

        let m_clean = engine.check(
            IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
            &[Some("api.github.com")],
        );
        assert!(!m_clean.matched);
    }
}
