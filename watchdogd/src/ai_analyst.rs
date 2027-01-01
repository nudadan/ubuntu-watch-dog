//! AI Risk Analyst for WatchDog v2.
//!
//! Uses Google Gemini Interactions API (`gemini-3.8-flash` by default, structured JSON output)
//! over a `SO_MARK = 0x5744`-exempt HTTPS socket, protected by:
//! - Bounded concurrency (max 2 simultaneous Gemini calls to prevent process/RAM storms)
//! - In-flight deduplication (same flow never triggers duplicate Gemini calls)
//! - 60-second circuit-breaker cooldown after network/SSL failures
//! - SQLite/in-memory caching + instant Smart Local Heuristic Analyst fallback.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tracing::warn;

use crate::models::{AiAnalysis, ConnectionEvent, Direction, Protocol, RiskLevel};
use crate::threat_intel::marked_https_post_json;

const MAX_CONCURRENT_GEMINI: usize = 2;
const FAILURE_COOLDOWN_SECS: u64 = 60;

pub struct AiAnalyst {
    cache: RwLock<HashMap<String, AiAnalysis>>,
    in_flight: Mutex<HashSet<String>>,
    active_calls: AtomicUsize,
    cooldown_until: Mutex<Option<Instant>>,
}

impl AiAnalyst {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
            active_calls: AtomicUsize::new(0),
            cooldown_until: Mutex::new(None),
        }
    }

    pub fn cache_len(&self) -> usize {
        self.cache.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn seed_cache(&self, entries: Vec<(String, AiAnalysis)>) {
        if let Ok(mut map) = self.cache.write() {
            for (k, mut v) in entries {
                v.cached = true;
                map.insert(k, v);
            }
        }
    }

    pub fn cache_key(ev: &ConnectionEvent) -> String {
        let remote = match ev.direction {
            Direction::Outbound => ev.hostname.as_deref().unwrap_or(&ev.dst_ip),
            Direction::Inbound => ev.hostname.as_deref().unwrap_or(&ev.src_ip),
        };
        let app = if !ev.process.exe_path.is_empty() {
            ev.process.exe_path.as_str()
        } else {
            ev.process.name.as_str()
        };
        format!(
            "{}|{}|{}|{}|{}|{}",
            ev.direction.as_str(),
            app,
            remote.to_lowercase(),
            ev.dst_port,
            ev.protocol_name,
            if ev.threat_intel.matched { "T" } else { "C" }
        )
    }

    /// Fast, zero-latency lookup: returns cached Gemini/local analysis or computes instant local heuristic.
    /// Returns `(analysis, needs_async_gemini_upgrade)`.
    pub fn analyze_fast(
        &self,
        ev: &ConnectionEvent,
        api_key: &str,
        enable_remote_ai: bool,
    ) -> (AiAnalysis, bool) {
        let key = Self::cache_key(ev);
        let has_key = enable_remote_ai && !api_key.trim().is_empty();

        if let Ok(map) = self.cache.read() {
            if let Some(existing) = map.get(&key) {
                let mut hit = existing.clone();
                hit.cached = true;
                let needs_upgrade = has_key && hit.provider != "gemini";
                return (hit, needs_upgrade);
            }
        }

        let local = local_heuristic_analysis(ev, has_key);
        (local, has_key)
    }

    /// Run full AI analysis (called from background task or explicit user click `✨ Analisa AI`).
    /// Enforces max concurrency, in-flight deduplication, and circuit-breaker cooldown.
    pub fn analyze(
        &self,
        ev: &ConnectionEvent,
        api_key: &str,
        model: &str,
        enable_remote_ai: bool,
        force_refresh: bool,
    ) -> (AiAnalysis, String, bool) {
        let key = Self::cache_key(ev);
        let has_key = enable_remote_ai && !api_key.trim().is_empty();

        if !force_refresh {
            if let Ok(map) = self.cache.read() {
                if let Some(existing) = map.get(&key) {
                    let mut hit = existing.clone();
                    hit.cached = true;
                    let should_upgrade = has_key && hit.provider != "gemini";
                    if !should_upgrade {
                        return (hit, key, false);
                    }
                }
            }
        }

        if !has_key {
            let local = local_heuristic_analysis(ev, false);
            self.insert_mem_cache(&key, &local);
            return (local, key, true);
        }

        // Check circuit-breaker cooldown (unless user explicitly clicked Analisa AI)
        if !force_refresh {
            if let Ok(cd) = self.cooldown_until.lock() {
                if let Some(until) = *cd {
                    if Instant::now() < until {
                        let mut local = local_heuristic_analysis(ev, true);
                        local.explanation = format!(
                            "{} (Gemini API sedang jeda sementara setelah error jaringan; klik 'Analisa AI' untuk coba lagi.)",
                            local.explanation
                        );
                        return (local, key, false);
                    }
                }
            }
        }

        // Deduplicate concurrent calls for the exact same flow
        {
            let mut inflight = self.in_flight.lock().unwrap();
            if inflight.contains(&key) {
                return (local_heuristic_analysis(ev, true), key, false);
            }
            // Enforce strict concurrency cap so we NEVER fork-storm python3 subprocesses
            let prev = self.active_calls.fetch_add(1, Ordering::SeqCst);
            if prev >= MAX_CONCURRENT_GEMINI {
                self.active_calls.fetch_sub(1, Ordering::SeqCst);
                return (local_heuristic_analysis(ev, true), key, false);
            }
            inflight.insert(key.clone());
        }

        // Execute Gemini call and always release concurrency slot + in_flight entry
        let timeout_secs = if force_refresh { 20 } else { 12 };
        let call_result = call_gemini_interactions(ev, api_key.trim(), model, timeout_secs);

        self.active_calls.fetch_sub(1, Ordering::SeqCst);
        if let Ok(mut inflight) = self.in_flight.lock() {
            inflight.remove(&key);
        }

        match call_result {
            Ok(ai) => {
                if let Ok(mut cd) = self.cooldown_until.lock() {
                    *cd = None;
                }
                self.insert_mem_cache(&key, &ai);
                (ai, key, true)
            }
            Err(e) => {
                warn!("Gemini AI analysis failed (entering {FAILURE_COOLDOWN_SECS}s cooldown): {e}");
                if let Ok(mut cd) = self.cooldown_until.lock() {
                    *cd = Some(Instant::now() + Duration::from_secs(FAILURE_COOLDOWN_SECS));
                }
                let mut local = local_heuristic_analysis(ev, true);
                let short_err = e
                    .to_string()
                    .lines()
                    .last()
                    .unwrap_or("timeout/network error")
                    .trim()
                    .to_string();
                local.explanation = format!(
                    "{} (Fallback lokal — Gemini API gagal: {short_err})",
                    local.explanation
                );
                (local, key, false)
            }
        }
    }

    fn insert_mem_cache(&self, key: &str, ai: &AiAnalysis) {
        if let Ok(mut map) = self.cache.write() {
            if map.len() > 2048 {
                map.clear();
            }
            map.insert(key.to_string(), ai.clone());
        }
    }
}

fn call_gemini_interactions(
    ev: &ConnectionEvent,
    api_key: &str,
    model: &str,
    timeout_secs: u64,
) -> Result<AiAnalysis> {
    let model_name = if model.trim().is_empty() {
        "gemini-3.8-flash"
    } else {
        model.trim()
    };

    let remote_ip = match ev.direction {
        Direction::Outbound => &ev.dst_ip,
        Direction::Inbound => &ev.src_ip,
    };
    let ancestry = ev
        .process
        .ancestry
        .iter()
        .rev()
        .map(|a| format!("{}({})", a.name, a.pid))
        .collect::<Vec<_>>()
        .join(" -> ");

    let prompt = format!(
        "Anda adalah analis keamanan siber (firewall AI) untuk pengguna desktop Ubuntu Linux (termasuk pengguna non-teknis). \
Evaluasi koneksi jaringan berikut dan berikan rekomendasi dalam Bahasa Indonesia yang singkat, jelas, dan mudah dipahami:\n\
- Arah: {}\n\
- Protokol: {} / IPv{}\n\
- Aplikasi / Proses: {} (PID: {:?}, User: {})\n\
- Path Executable: {} (Deleted: {})\n\
- Paket sistem dpkg: {}\n\
- Command line: {}\n\
- Silsilah proses: {}\n\
- Tujuan/Remote: IP={} Hostname={} Port={} (Service: {})\n\
- Cakupan Jaringan / GeoIP: {} | Negara: {} | Org/ISP: {} | ASN: {}\n\
- Threat Intelligence DB: matched={} ({})\n\
- Indikator Risiko Heuristik ({:?}): {}\n\n\
Pedoman penilaian:\n\
- verdict='allow' (risk_score 0-30) jika jelas sah dan aman.\n\
- verdict='review' (risk_score 31-74) jika ambigu, aplikasi tak dikenal, atau perlu konfirmasi pengguna.\n\
- verdict='deny' (risk_score 75-100) jika Threat Intel cocok, binary terhapus / di /tmp, atau sangat mencurigakan.\n\
Jawab HANYA sesuai schema JSON.",
        ev.direction.as_str(),
        ev.protocol_name,
        ev.ip_version,
        ev.process.name,
        ev.process.pid,
        ev.process.username,
        ev.process.exe_path,
        ev.process.exe_deleted,
        ev.process.package_name.as_deref().unwrap_or("tidak ada"),
        ev.process.cmdline.join(" "),
        ancestry,
        remote_ip,
        ev.hostname.as_deref().unwrap_or("(IP langsung)"),
        ev.dst_port,
        ev.service_name.as_deref().unwrap_or("-"),
        ev.geo.network_scope,
        ev.geo.country.as_deref().unwrap_or("-"),
        ev.geo.org.as_deref().or(ev.geo.isp.as_deref()).unwrap_or("-"),
        ev.geo.asn.as_deref().unwrap_or("-"),
        ev.threat_intel.matched,
        ev.threat_intel.description,
        ev.risk_level,
        ev.risk_reasons.join("; ")
    );

    let thinking_level = if model_name.contains("3.5-flash-lite") || model_name.contains("3.6-flash") {
        "minimal"
    } else {
        "low"
    };

    let body = serde_json::json!({
        "model": model_name,
        "input": prompt,
        "generation_config": {
            "thinking_level": thinking_level,
            "max_output_tokens": 512
        },
        "response_format": {
            "type": "text",
            "mime_type": "application/json",
            "schema": {
                "type": "object",
                "properties": {
                    "verdict": { "type": "string", "enum": ["allow", "review", "deny"] },
                    "risk_score": { "type": "integer" },
                    "summary": { "type": "string" },
                    "explanation": { "type": "string" },
                    "recommended_scope": {
                        "type": "string",
                        "enum": ["app_host_port", "app_host", "app_only", "host_port", "once"]
                    }
                },
                "required": ["verdict", "risk_score", "summary", "explanation", "recommended_scope"]
            }
        }
    });

    let resp_str = marked_https_post_json(
        "https://generativelanguage.googleapis.com/v1beta/interactions",
        &[
            ("x-goog-api-key", api_key),
            ("Content-Type", "application/json"),
            ("Api-Revision", "2026-05-20"),
        ],
        &body.to_string(),
        timeout_secs,
    )?;

    let resp_val: serde_json::Value = serde_json::from_str(&resp_str)?;
    let text = extract_interaction_text(&resp_val)
        .ok_or_else(|| anyhow!("Tidak dapat membaca teks JSON dari respons Gemini"))?;

    let json_start = text.find('{').unwrap_or(0);
    let json_end = text.rfind('}').map(|i| i + 1).unwrap_or(text.len());
    let parsed: serde_json::Value = serde_json::from_str(&text[json_start..json_end])?;

    let verdict = parsed
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("review")
        .to_lowercase();
    let risk_score = parsed
        .get("risk_score")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(100) as u8;
    let summary = parsed
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("Analisis Gemini AI selesai")
        .to_string();
    let explanation = parsed
        .get("explanation")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let recommended_scope = parsed
        .get("recommended_scope")
        .and_then(|v| v.as_str())
        .unwrap_or("app_host_port")
        .to_string();

    Ok(AiAnalysis {
        provider: "gemini".to_string(),
        model: model_name.to_string(),
        verdict,
        risk_score,
        summary,
        explanation,
        recommended_scope,
        cached: false,
    })
}

fn extract_interaction_text(val: &serde_json::Value) -> Option<String> {
    if let Some(steps) = val.get("steps").and_then(|s| s.as_array()) {
        for step in steps.iter().rev() {
            if let Some(content) = step.get("content").and_then(|c| c.as_array()) {
                for item in content {
                    if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                        if !t.trim().is_empty() {
                            return Some(t.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(outputs) = val.get("outputs").and_then(|o| o.as_array()) {
        for item in outputs.iter().rev() {
            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                if !t.trim().is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

/// Rich offline Smart Local Risk Analyst that translates technical network telemetry
/// into clear, plain Indonesian guidance with zero latency.
pub fn local_heuristic_analysis(ev: &ConnectionEvent, has_api_key: bool) -> AiAnalysis {
    let host_label = ev
        .hostname
        .as_deref()
        .unwrap_or(if ev.direction == Direction::Inbound {
            &ev.src_ip
        } else {
            &ev.dst_ip
        });

    if ev.threat_intel.matched {
        return AiAnalysis {
            provider: "local_heuristic".to_string(),
            model: "WatchDog Threat Engine".to_string(),
            verdict: "deny".to_string(),
            risk_score: 98,
            summary: format!("ANCAMAN TERKONFIRMASI: {}", ev.threat_intel.category),
            explanation: format!(
                "{}. Koneksi ini sangat berbahaya karena alamat tujuan tercatat aktif dalam database keamanan siber. Sangat disarankan untuk MENOLAK (Deny) dan memeriksa aplikasi '{}'.",
                ev.threat_intel.description, ev.process.name
            ),
            recommended_scope: "host_only".to_string(),
            cached: false,
        };
    }

    if ev.process.exe_deleted
        || ev.process.exe_path.starts_with("/tmp/")
        || ev.process.exe_path.starts_with("/dev/shm/")
    {
        return AiAnalysis {
            provider: "local_heuristic".to_string(),
            model: "WatchDog Heuristic Analyst".to_string(),
            verdict: "deny".to_string(),
            risk_score: 92,
            summary: "Sangat mencurigakan: binary sementara atau sudah dihapus dari disk".to_string(),
            explanation: format!(
                "Proses '{}' berjalan dari lokasi tidak wajar ({}) atau file eksekusinya sudah dihapus dari disk sambil tetap menghubungi {}:{}. Pola ini umum ditemukan pada malware/backdoor — sebaiknya DITOLAK.",
                ev.process.name, ev.process.exe_path, host_label, ev.dst_port
            ),
            recommended_scope: "app_only".to_string(),
            cached: false,
        };
    }

    if ev.direction == Direction::Inbound && !ev.geo.is_private {
        return AiAnalysis {
            provider: "local_heuristic".to_string(),
            model: "WatchDog Heuristic Analyst".to_string(),
            verdict: "deny".to_string(),
            risk_score: 82,
            summary: format!("Koneksi MASUK dari internet publik ke port {}", ev.dst_port),
            explanation: format!(
                "Alamat publik {} ({}) mencoba menghubungi komputer Anda secara langsung pada port {}. Kecuali Anda sengaja menjalankan server publik (seperti SSH), sebaiknya TOLAK koneksi masuk dari internet.",
                host_label,
                ev.geo.org.as_deref().unwrap_or("Organisasi tidak dikenal"),
                ev.dst_port
            ),
            recommended_scope: "host_port".to_string(),
            cached: false,
        };
    }

    if ev.geo.is_private {
        let (summary, expl, score, verdict) = match (ev.protocol, ev.dst_port) {
            (Protocol::Udp, 5353) => (
                "Penemuan perangkat lokal (mDNS / Bonjour)".to_string(),
                "Trafik mDNS standar di jaringan Wi-Fi/LAN lokal untuk menemukan perangkat seperti Smart TV, printer, atau laptop lain. Aman di jaringan rumah/kantor.",
                10,
                "allow",
            ),
            (Protocol::Udp, 6667) => (
                "Broadcast perangkat Smart Home (Tuya / Smart Life) di LAN".to_string(),
                "Perangkat IoT rumah pintar (lampu/colokan/AC Wi-Fi) mengirim sinyal broadcast di LAN lokal. Bukan bahaya, namun PC Anda umumnya tidak perlu menerimanya (aman untuk ditolak atau diabaikan).",
                25,
                "review",
            ),
            (Protocol::Udp, 57621) => (
                "Spotify Local Discovery di jaringan LAN".to_string(),
                "Perangkat lain di Wi-Fi Anda sedang membuka Spotify dan mencari perangkat lokal lain. Aman di jaringan rumah, opsional untuk ditolak jika tidak digunakan.",
                20,
                "allow",
            ),
            (Protocol::Udp, 3289) => (
                "Pencarian Printer Epson (ENPC) di LAN".to_string(),
                "Sinyal jaringan lokal dari printer/aplikasi Epson pada jaringan Wi-Fi Anda. Aman jika Anda menggunakan printer Epson.",
                12,
                "allow",
            ),
            (Protocol::Udp, 137 | 138) => (
                "Broadcast NetBIOS / Windows File Sharing di LAN".to_string(),
                "Perangkat Windows di jaringan lokal mencari komputer/printer bersama. Aman di LAN rumah, sebaiknya ditolak jika berada di Wi-Fi publik.",
                35,
                "review",
            ),
            (Protocol::Other(2), _) => (
                "Protokol multicast jaringan lokal (IGMP)".to_string(),
                "Router atau Access Point Anda mengelola grup multicast (mDNS/Chromecast/IPTV) di jaringan lokal. Normal dan aman.",
                8,
                "allow",
            ),
            _ => (
                format!("Koneksi jaringan lokal ({})", ev.geo.network_scope),
                "Komunikasi berlangsung di dalam jaringan lokal/VPN Anda sendiri (bukan internet publik). Umumnya aman selama Anda mengenali aplikasinya.",
                22,
                "allow",
            ),
        };
        return AiAnalysis {
            provider: "local_heuristic".to_string(),
            model: "WatchDog Heuristic Analyst".to_string(),
            verdict: verdict.to_string(),
            risk_score: score,
            summary,
            explanation: expl.to_string(),
            recommended_scope: "app_host_port".to_string(),
            cached: false,
        };
    }

    let org_lower = ev
        .geo
        .org
        .as_deref()
        .or(ev.geo.isp.as_deref())
        .unwrap_or("")
        .to_lowercase();
    let reputable_org = [
        "google",
        "canonical",
        "github",
        "cloudflare",
        "mozilla",
        "fastly",
        "microsoft",
        "amazon",
        "meta",
        "whatsapp",
        "apple",
    ]
    .iter()
    .any(|k| org_lower.contains(k));

    if ev.risk_level == RiskLevel::Low && (ev.process.package_name.is_some() || reputable_org) {
        return AiAnalysis {
            provider: "local_heuristic".to_string(),
            model: "WatchDog Heuristic Analyst".to_string(),
            verdict: "allow".to_string(),
            risk_score: 14,
            summary: format!("Trafik sah dari {} ke {}", ev.process.name, host_label),
            explanation: format!(
                "Aplikasi '{}'{} menghubungi '{}' pada port {} yang terenkripsi/standar, dimiliki oleh {}. Tidak ditemukan indikator ancaman di database keamanan.",
                ev.process.name,
                ev.process
                    .package_name
                    .as_deref()
                    .map(|p| format!(" (paket resmi {p})"))
                    .unwrap_or_default(),
                host_label,
                ev.dst_port,
                ev.geo.org.as_deref().unwrap_or("penyedia terpercaya")
            ),
            recommended_scope: "app_host_port".to_string(),
            cached: false,
        };
    }

    let score = match ev.risk_level {
        RiskLevel::Low => 28,
        RiskLevel::Medium => 55,
        RiskLevel::High => 80,
    };
    let api_hint = if has_api_key {
        ""
    } else {
        " (Tambahkan Gemini API Key di Pengaturan untuk analisis AI mendalam)."
    };
    AiAnalysis {
        provider: "local_heuristic".to_string(),
        model: "WatchDog Heuristic Analyst".to_string(),
        verdict: "review".to_string(),
        risk_score: score,
        summary: format!(
            "Perlu tinjauan manual: {} → {}:{}",
            ev.process.name, host_label, ev.dst_port
        ),
        explanation: format!(
            "Aplikasi '{}' tidak terdaftar di paket sistem standar atau menggunakan tujuan/port yang jarang dipakai ({}:{}). Bersih dari database malware, namun pastikan Anda memang sengaja menjalankan aplikasi ini.{}",
            ev.process.name, host_label, ev.dst_port, api_hint
        ),
        recommended_scope: "app_host_port".to_string(),
        cached: false,
    }
}
