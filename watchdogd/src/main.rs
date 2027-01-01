mod ai_analyst;
mod enrich;
mod ipc;
mod models;
mod nfqueue;
mod nft;
mod packet;
mod process;
mod rules;
mod sha256;
mod smart_policy;
mod storage;
mod threat_intel;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use clap::Parser;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::ai_analyst::{local_heuristic_analysis, AiAnalyst};
use crate::enrich::{assess_risk, Enricher};
use crate::ipc::{cleanup_socket, start_ipc_server, IpcBroadcaster};
use crate::models::{
    AncestorProcess, ClientMessage, ConnectionEvent, DaemonConfig, DaemonStats, Direction,
    FirewallMode, GeoInfo, ProcessInfo, PromptDecision, PromptPayload, Protocol, RiskLevel,
    RuleDuration, ServerMessage, ThreatIntelMatch, Verdict,
};
use crate::nfqueue::{NfQueue, NfqPacket, VerdictSender};
use crate::nft::NftManager;
use crate::packet::{extract_tls_sni, parse_dns_response, DnsCache, ParsedPacket};
use crate::process::ProcessResolver;
use crate::rules::{build_rule_from_decision, RuleEngine};
use crate::smart_policy::{triage_event, TriageOutcome};
use crate::storage::Storage;
use crate::threat_intel::ThreatIntelEngine;

const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(
    name = "watchdogd",
    version,
    about = "WatchDog Linux Application Firewall Daemon (IN/OUT NFQUEUE monitor)"
)]
struct Args {
    /// Unix socket path for GUI/CLI IPC communication
    #[arg(long, default_value = "/run/watchdog/watchdog.sock")]
    socket: PathBuf,

    /// Data directory for SQLite database (rules, history, geoip cache)
    #[arg(long, default_value = "/var/lib/watchdog")]
    data_dir: PathBuf,

    /// Run in simulation mode (no root/NFQUEUE required; useful for testing UI & rules)
    #[arg(long, default_value_t = false)]
    simulate: bool,

    /// Override initial firewall mode (interactive | monitor | paused)
    #[arg(long)]
    mode: Option<String>,
}

/// Flow deduplication key so TCP SYN retransmissions join the existing pending prompt.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    direction: Direction,
    app_id: String,
    proto: String,
    remote_ip: String,
    dst_port: u16,
}

struct PendingPrompt {
    payload: PromptPayload,
    flow_key: FlowKey,
    packet_ids: Vec<u32>,
    expires_instant: Instant,
    paused: bool,
    paused_remaining: Duration,
    created_instant: Instant,
}

struct DaemonState {
    config: RwLock<DaemonConfig>,
    rule_engine: Mutex<RuleEngine>,
    storage: Storage,
    dns_cache: DnsCache,
    enricher: Enricher,
    threat_intel: ThreatIntelEngine,
    ai_analyst: AiAnalyst,
    proc_resolver: ProcessResolver,
    broadcaster: Arc<IpcBroadcaster>,
    pending_prompts: Mutex<HashMap<String, PendingPrompt>>,
    flow_to_prompt: Mutex<HashMap<FlowKey, String>>,
    verdict_sender: Mutex<Option<VerdictSender>>,
    nft_manager: Mutex<NftManager>,
    allowed_count: AtomicU64,
    denied_count: AtomicU64,
    auto_allowed_count: AtomicU64,
    threat_blocked_count: AtomicU64,
    prompted_count: AtomicU64,
    last_state_broadcast: Mutex<Instant>,
    started_at: Instant,
    simulation_mode: bool,
}

impl DaemonState {
    fn stats(&self) -> DaemonStats {
        let pending_prompts = self.pending_prompts.lock().map(|m| m.len()).unwrap_or(0);
        let active_rules = self
            .rule_engine
            .lock()
            .map(|r| r.active_count())
            .unwrap_or(0);
        let nft_active = self
            .nft_manager
            .lock()
            .map(|n| n.is_active())
            .unwrap_or(false);

        DaemonStats {
            allowed_count: self.allowed_count.load(Ordering::Relaxed),
            denied_count: self.denied_count.load(Ordering::Relaxed),
            auto_allowed_count: self.auto_allowed_count.load(Ordering::Relaxed),
            threat_blocked_count: self.threat_blocked_count.load(Ordering::Relaxed),
            prompted_count: self.prompted_count.load(Ordering::Relaxed),
            pending_prompts,
            active_rules,
            dns_cache_entries: self.dns_cache.len(),
            geo_cache_entries: self.enricher.geo_cache_len(),
            ai_cache_entries: self.ai_analyst.cache_len(),
            threat_stats: self.threat_intel.stats(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            simulation_mode: self.simulation_mode,
            nft_active,
            connected_clients: self.broadcaster.client_count(),
        }
    }

    fn current_config(&self) -> DaemonConfig {
        self.config.read().unwrap().clone()
    }

    fn broadcast_state(&self) {
        if let Ok(mut last) = self.last_state_broadcast.lock() {
            *last = Instant::now();
        }
        self.broadcaster.broadcast(&ServerMessage::StateUpdate {
            config: self.current_config(),
            stats: self.stats(),
        });
    }

    /// Throttled state broadcast for high-frequency packet events (max ~2/sec).
    fn broadcast_state_throttled(&self) {
        let should_send = if let Ok(mut last) = self.last_state_broadcast.lock() {
            if last.elapsed() >= Duration::from_millis(500) {
                *last = Instant::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_send {
            self.broadcaster.broadcast(&ServerMessage::StateUpdate {
                config: self.current_config(),
                stats: self.stats(),
            });
        }
    }

    fn send_kernel_verdict(&self, packet_ids: &[u32], verdict: Verdict) {
        if let Ok(guard) = self.verdict_sender.lock() {
            if let Some(ref sender) = *guard {
                for &pid in packet_ids {
                    if let Err(e) = sender.send_verdict(pid, verdict) {
                        warn!("Failed sending NFQUEUE verdict for pkt #{pid}: {e}");
                    }
                }
            }
        }
    }

    fn record_and_broadcast_event(&self, event: ConnectionEvent) {
        match event.verdict {
            Verdict::Allow => {
                self.allowed_count.fetch_add(1, Ordering::Relaxed);
            }
            Verdict::Deny => {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Err(e) = self.storage.insert_event(&event) {
            warn!("Failed to persist event: {e}");
        }
        self.broadcaster
            .broadcast(&ServerMessage::ConnectionEvent { event });
        self.broadcast_state_throttled();
    }

    /// Process a single intercepted live NFQUEUE packet.
    fn handle_nfq_packet(self: &Arc<Self>, nfq_pkt: NfqPacket) {
        let cfg = self.current_config();

        // Fast bypass if paused
        if cfg.mode == FirewallMode::Paused {
            self.send_kernel_verdict(&[nfq_pkt.packet_id], Verdict::Allow);
            return;
        }

        let Some(parsed) = ParsedPacket::parse(&nfq_pkt.payload) else {
            self.send_kernel_verdict(&[nfq_pkt.packet_id], Verdict::Allow);
            return;
        };

        let remote_ip = match nfq_pkt.direction {
            Direction::Outbound => parsed.dst_ip,
            Direction::Inbound => parsed.src_ip,
        };

        // Resolve process forensics
        let process = self.proc_resolver.resolve_packet_process(
            nfq_pkt.direction,
            parsed.protocol,
            parsed.src_ip,
            parsed.src_port,
            parsed.dst_ip,
            parsed.dst_port,
            nfq_pkt.uid,
            nfq_pkt.gid,
        );

        // Extract hostname from TLS SNI, passive DNS cache, or Reverse DNS PTR
        let tls_sni = extract_tls_sni(parsed.l4_payload(&nfq_pkt.payload));
        let dns_host = self.dns_cache.lookup(&remote_ip);
        let reverse_dns = if dns_host.is_none() && tls_sni.is_none() {
            self.enricher.lookup_ptr(remote_ip, cfg.enable_reverse_dns)
        } else {
            None
        };

        let (hostname, hostname_source) = if let Some(ref sni) = tls_sni {
            (Some(sni.clone()), Some("tls_sni".to_string()))
        } else if let Some(ref dh) = dns_host {
            (Some(dh.clone()), Some("dns_cache".to_string()))
        } else if let Some(ref ptr) = reverse_dns {
            (Some(ptr.clone()), Some("ptr".to_string()))
        } else {
            (None, None)
        };

        // GeoIP / ASN / Network scope enrichment
        let (geo, freshly_fetched) = self.enricher.lookup_geo(remote_ip, cfg.enable_geoip);
        if freshly_fetched {
            let _ = self.storage.upsert_geo_cache(&geo, Utc::now().timestamp());
        }

        let service_name = self.enricher.lookup_service(parsed.dst_port, parsed.protocol);
        let (mut risk_level, mut risk_reasons) = assess_risk(
            nfq_pkt.direction,
            parsed.dst_port,
            hostname.as_deref(),
            &geo,
            &process,
        );

        let threat_intel = if cfg.enable_threat_intel {
            self.threat_intel.check(
                remote_ip,
                &[
                    hostname.as_deref(),
                    tls_sni.as_deref(),
                    reverse_dns.as_deref(),
                ],
            )
        } else {
            ThreatIntelMatch::default()
        };

        if threat_intel.matched {
            risk_level = RiskLevel::High;
            risk_reasons.insert(0, format!("ANCAMAN THREAT INTEL: {}", threat_intel.description));
        }

        let now = Utc::now();
        let event = ConnectionEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now.timestamp(),
            timestamp_iso: now.to_rfc3339(),
            direction: nfq_pkt.direction,
            protocol: parsed.protocol,
            protocol_name: parsed.protocol.as_str(),
            ip_version: parsed.ip_version,
            src_ip: parsed.src_ip.to_string(),
            src_port: parsed.src_port,
            dst_ip: parsed.dst_ip.to_string(),
            dst_port: parsed.dst_port,
            interface: nfq_pkt.interface,
            service_name,
            hostname,
            hostname_source,
            tls_sni,
            reverse_dns,
            geo,
            process,
            risk_level,
            risk_reasons,
            threat_intel,
            ai_analysis: None,
            verdict: Verdict::Allow,
            verdict_reason: String::new(),
            matched_rule_id: None,
            packet_len: parsed.total_len,
        };

        self.evaluate_or_prompt(event, Some(nfq_pkt.packet_id));
    }

    /// Core decision pipeline shared by live NFQUEUE packets and simulated events.
    /// Zero blocking cloud-AI calls on the hot packet path: uses instant local/cached AI,
    /// then upgrades open prompts asynchronously with Gemini (bounded & deduplicated).
    fn evaluate_or_prompt(self: &Arc<Self>, mut event: ConnectionEvent, packet_id: Option<u32>) {
        let cfg = self.current_config();

        if cfg.mode == FirewallMode::Paused {
            if let Some(pid) = packet_id {
                self.send_kernel_verdict(&[pid], Verdict::Allow);
            }
            return;
        }

        // 1. Check existing user firewall rules first (explicit user decisions always win)
        let rule_match = {
            let mut engine = self.rule_engine.lock().unwrap();
            engine.evaluate(&event)
        };

        if let Some((verdict, rule_id, updated_rule)) = rule_match {
            if updated_rule.duration == RuleDuration::Always {
                let _ = self.storage.upsert_rule(&updated_rule);
            }
            let effective_verdict = if cfg.mode == FirewallMode::Monitor {
                Verdict::Allow
            } else {
                verdict
            };
            if let Some(pid) = packet_id {
                self.send_kernel_verdict(&[pid], effective_verdict);
            }
            event.verdict = effective_verdict;
            event.matched_rule_id = Some(rule_id.clone());
            event.verdict_reason = if cfg.mode == FirewallMode::Monitor && verdict == Verdict::Deny
            {
                format!("monitor_would_deny_rule:{rule_id}")
            } else {
                format!("rule:{rule_id}")
            };
            self.record_and_broadcast_event(event);
            return;
        }

        // 2. Monitor-only mode: always allow and record
        if cfg.mode == FirewallMode::Monitor {
            if let Some(pid) = packet_id {
                self.send_kernel_verdict(&[pid], Verdict::Allow);
            }
            event.verdict = Verdict::Allow;
            event.verdict_reason = "monitor_mode".to_string();
            self.record_and_broadcast_event(event);
            return;
        }

        // 3. Smart Auto-Pilot / SmartGuard Triage + Threat Intel Auto-Block + AI Risk Analyst
        let triage = triage_event(&event);
        match triage {
            TriageOutcome::ThreatDetected(reason) => {
                event.ai_analysis = Some(local_heuristic_analysis(&event, !cfg.gemini_api_key.trim().is_empty()));
                if cfg.auto_block_threats
                    && matches!(cfg.mode, FirewallMode::AutoPilot | FirewallMode::SmartGuard)
                {
                    if let Some(pid) = packet_id {
                        self.send_kernel_verdict(&[pid], Verdict::Deny);
                    }
                    event.verdict = Verdict::Deny;
                    event.verdict_reason = format!("auto_block_{reason}");
                    self.threat_blocked_count.fetch_add(1, Ordering::Relaxed);
                    self.record_and_broadcast_event(event);
                    return;
                }
            }
            TriageOutcome::AutoPreApprove(reason) => {
                if matches!(cfg.mode, FirewallMode::AutoPilot | FirewallMode::SmartGuard) {
                    if let Some(pid) = packet_id {
                        self.send_kernel_verdict(&[pid], Verdict::Allow);
                    }
                    event.ai_analysis = Some(local_heuristic_analysis(&event, !cfg.gemini_api_key.trim().is_empty()));
                    event.verdict = Verdict::Allow;
                    event.verdict_reason = reason;
                    self.auto_allowed_count.fetch_add(1, Ordering::Relaxed);
                    self.record_and_broadcast_event(event);
                    return;
                }
            }
            TriageOutcome::NeedsAiOrReview => {
                // Zero-latency lookup: uses cached Gemini/local result or instant local heuristic
                let (ai, needs_gemini_upgrade) = self.ai_analyst.analyze_fast(
                    &event,
                    &cfg.gemini_api_key,
                    cfg.enable_ai_analysis,
                );
                let ai_allows_safely = cfg.mode == FirewallMode::AutoPilot
                    && ai.verdict == "allow"
                    && ai.risk_score <= 25
                    && event.risk_level != RiskLevel::High;
                let ai_provider = ai.provider.clone();
                event.ai_analysis = Some(ai);

                if ai_allows_safely {
                    if let Some(pid) = packet_id {
                        self.send_kernel_verdict(&[pid], Verdict::Allow);
                    }
                    event.verdict = Verdict::Allow;
                    event.verdict_reason = format!("auto_pilot_ai_allow:{ai_provider}");
                    self.auto_allowed_count.fetch_add(1, Ordering::Relaxed);
                    self.record_and_broadcast_event(event);
                    return;
                }
                // Note: if this flow creates a new deduplicated prompt below, we will trigger
                // a single non-blocking background Gemini upgrade for that prompt!
                let _ = needs_gemini_upgrade;
            }
            TriageOutcome::MustPromptUser => {
                let (ai, _) = self.ai_analyst.analyze_fast(
                    &event,
                    &cfg.gemini_api_key,
                    cfg.enable_ai_analysis,
                );
                event.ai_analysis = Some(ai);
            }
        }

        // 4. Interactive prompt fallback when no UI client is connected
        if self.broadcaster.client_count() == 0 {
            let action = if event.threat_intel.matched && cfg.auto_block_threats {
                Verdict::Deny
            } else {
                cfg.no_ui_action
            };
            if let Some(pid) = packet_id {
                self.send_kernel_verdict(&[pid], action);
            }
            event.verdict = action;
            event.verdict_reason = match action {
                Verdict::Allow => "no_ui_auto_allow".to_string(),
                Verdict::Deny => "no_ui_auto_deny".to_string(),
            };
            self.record_and_broadcast_event(event);
            return;
        }

        // Ensure interactive prompts in Interactive mode also carry an instant local/cached AI assessment
        let needs_async_gemini = if event.ai_analysis.is_none() {
            let (ai, upgrade) = self.ai_analyst.analyze_fast(
                &event,
                &cfg.gemini_api_key,
                cfg.enable_ai_analysis,
            );
            event.ai_analysis = Some(ai);
            upgrade
        } else {
            cfg.enable_ai_analysis
                && !cfg.gemini_api_key.trim().is_empty()
                && event
                    .ai_analysis
                    .as_ref()
                    .map(|a| a.provider != "gemini")
                    .unwrap_or(true)
        };

        // 4. Deduplicate retransmitted SYN packets for an already-pending prompt
        let remote_ip = match event.direction {
            Direction::Outbound => event.dst_ip.clone(),
            Direction::Inbound => event.src_ip.clone(),
        };
        let app_id = if !event.process.exe_path.is_empty() {
            event.process.exe_path.clone()
        } else {
            event.process.name.clone()
        };
        let flow_key = FlowKey {
            direction: event.direction,
            app_id,
            proto: event.protocol_name.clone(),
            remote_ip,
            dst_port: event.dst_port,
        };

        {
            let mut flow_map = self.flow_to_prompt.lock().unwrap();
            let mut pending = self.pending_prompts.lock().unwrap();

            if let Some(existing_prompt_id) = flow_map.get(&flow_key).cloned() {
                if let Some(entry) = pending.get_mut(&existing_prompt_id) {
                    if let Some(pid) = packet_id {
                        entry.packet_ids.push(pid);
                    }
                    return;
                } else {
                    flow_map.remove(&flow_key);
                }
            }

            let prompt_id = Uuid::new_v4().to_string();
            // 0 = manual / no automatic timeout; otherwise clamp 5..=300 seconds
            let timeout_secs = if cfg.prompt_timeout_secs == 0 {
                0
            } else {
                cfg.prompt_timeout_secs.clamp(5, 300)
            };
            let now_ts = Utc::now().timestamp();
            let expires_at = if timeout_secs == 0 {
                0
            } else {
                now_ts + timeout_secs as i64
            };
            let payload = PromptPayload {
                prompt_id: prompt_id.clone(),
                timeout_secs,
                expires_at,
                default_action: cfg.timeout_action,
                event: event.clone(),
            };

            let mut pkt_ids = Vec::new();
            if let Some(pid) = packet_id {
                pkt_ids.push(pid);
            }

            let now_inst = Instant::now();
            // If another prompt is already shown, start queued prompts paused until UI displays them
            let start_paused = !pending.is_empty() || timeout_secs == 0;
            let initial_dur = Duration::from_secs(if timeout_secs == 0 { 600 } else { timeout_secs });

            pending.insert(
                prompt_id.clone(),
                PendingPrompt {
                    payload: payload.clone(),
                    flow_key: flow_key.clone(),
                    packet_ids: pkt_ids,
                    expires_instant: now_inst + initial_dur,
                    paused: start_paused,
                    paused_remaining: initial_dur,
                    created_instant: now_inst,
                },
            );
            flow_map.insert(flow_key, prompt_id);
            self.prompted_count.fetch_add(1, Ordering::Relaxed);

            self.broadcaster
                .broadcast(&ServerMessage::PromptRequest { prompt: payload });
        }

        // Non-blocking async Gemini AI upgrade ONLY once per deduplicated prompt!
        if needs_async_gemini {
            let st = Arc::clone(self);
            let ev_clone = event.clone();
            let api_key = cfg.gemini_api_key.clone();
            let model = cfg.gemini_model.clone();
            thread::spawn(move || {
                let (ai, cache_key, should_persist) =
                    st.ai_analyst.analyze(&ev_clone, &api_key, &model, true, false);
                if should_persist {
                    let _ = st
                        .storage
                        .upsert_ai_cache(&cache_key, &ai, Utc::now().timestamp());
                }
                if ai.provider == "gemini" {
                    st.broadcaster.broadcast(&ServerMessage::AiAnalysisResult {
                        event_id: ev_clone.id,
                        analysis: ai,
                    });
                }
            });
        }

        self.broadcast_state_throttled();
    }

    fn resolve_prompt(&self, decision: PromptDecision) -> Result<String> {
        let pending_entry = {
            let mut pending = self.pending_prompts.lock().unwrap();
            let mut flow_map = self.flow_to_prompt.lock().unwrap();
            let Some(entry) = pending.remove(&decision.prompt_id) else {
                return Ok("Prompt already resolved or timed out".to_string());
            };
            flow_map.remove(&entry.flow_key);
            entry
        };

        // Release queued kernel packets immediately
        self.send_kernel_verdict(&pending_entry.packet_ids, decision.action);

        let mut event = pending_entry.payload.event;
        event.verdict = decision.action;
        event.verdict_reason = format!(
            "user_decision:{:?}:{:?}",
            decision.duration, decision.scope
        );

        // Create and save rule if duration is UntilReboot or Always
        if let Some(new_rule) = build_rule_from_decision(&event, &decision) {
            event.matched_rule_id = Some(new_rule.id.clone());
            if new_rule.duration == RuleDuration::Always {
                if let Err(e) = self.storage.upsert_rule(&new_rule) {
                    warn!("Failed to persist new rule: {e}");
                }
            }
            {
                let mut engine = self.rule_engine.lock().unwrap();
                engine.upsert(new_rule);
            }
            let rules = self.rule_engine.lock().unwrap().list();
            self.broadcaster.broadcast(&ServerMessage::RulesList { rules });
        }

        self.broadcaster.broadcast(&ServerMessage::PromptResolved {
            prompt_id: decision.prompt_id.clone(),
            verdict: decision.action,
            reason: "user_decision".to_string(),
        });

        self.record_and_broadcast_event(event);

        // Immediately resolve any other queued pending prompts that now match the new rule!
        self.reevaluate_pending_prompts();
        Ok("Decision applied".to_string())
    }

    /// Re-check all remaining pending prompts against the current rule engine
    /// so creating a broader rule (e.g. AppOnly or PortOnly) clears matching queued prompts at once.
    fn reevaluate_pending_prompts(&self) {
        let mut matched_entries: Vec<(PendingPrompt, Verdict, String)> = Vec::new();
        {
            let mut pending = self.pending_prompts.lock().unwrap();
            let mut flow_map = self.flow_to_prompt.lock().unwrap();
            let mut engine = self.rule_engine.lock().unwrap();

            let mut to_remove = Vec::new();
            for (pid, entry) in pending.iter() {
                if let Some((verdict, rule_id, updated_rule)) = engine.evaluate(&entry.payload.event) {
                    if updated_rule.duration == RuleDuration::Always {
                        let _ = self.storage.upsert_rule(&updated_rule);
                    }
                    to_remove.push((pid.clone(), verdict, rule_id));
                }
            }
            for (pid, verdict, rule_id) in to_remove {
                if let Some(entry) = pending.remove(&pid) {
                    flow_map.remove(&entry.flow_key);
                    matched_entries.push((entry, verdict, rule_id));
                }
            }
        }

        for (entry, verdict, rule_id) in matched_entries {
            self.send_kernel_verdict(&entry.packet_ids, verdict);
            self.broadcaster.broadcast(&ServerMessage::PromptResolved {
                prompt_id: entry.payload.prompt_id.clone(),
                verdict,
                reason: format!("rule:{rule_id}"),
            });
            let mut ev = entry.payload.event;
            ev.verdict = verdict;
            ev.matched_rule_id = Some(rule_id.clone());
            ev.verdict_reason = format!("rule:{rule_id}");
            self.record_and_broadcast_event(ev);
        }
    }

    fn extend_prompt(&self, prompt_id: &str, secs: u64) {
        let clamped = secs.clamp(5, 300);
        let updated = {
            let mut pending = self.pending_prompts.lock().unwrap();
            if let Some(entry) = pending.get_mut(prompt_id) {
                let dur = Duration::from_secs(clamped);
                entry.paused = false;
                entry.paused_remaining = dur;
                entry.expires_instant = Instant::now() + dur;
                let new_exp = Utc::now().timestamp() + clamped as i64;
                entry.payload.timeout_secs = clamped;
                entry.payload.expires_at = new_exp;
                Some((new_exp, clamped, false))
            } else {
                None
            }
        };
        if let Some((expires_at, timeout_secs, paused)) = updated {
            self.broadcaster.broadcast(&ServerMessage::PromptTimerUpdated {
                prompt_id: prompt_id.to_string(),
                expires_at,
                timeout_secs,
                paused,
            });
        }
    }

    fn pause_prompt(&self, prompt_id: &str, paused: bool) {
        let updated = {
            let mut pending = self.pending_prompts.lock().unwrap();
            if let Some(entry) = pending.get_mut(prompt_id) {
                let now = Instant::now();
                if paused && !entry.paused {
                    entry.paused_remaining = entry
                        .expires_instant
                        .saturating_duration_since(now)
                        .max(Duration::from_secs(5));
                    entry.paused = true;
                } else if !paused && entry.paused {
                    entry.paused = false;
                    let rem = entry.paused_remaining.max(Duration::from_secs(10));
                    entry.expires_instant = now + rem;
                    entry.payload.expires_at = Utc::now().timestamp() + rem.as_secs() as i64;
                }
                Some((
                    entry.payload.expires_at,
                    entry.payload.timeout_secs,
                    entry.paused,
                ))
            } else {
                None
            }
        };
        if let Some((expires_at, timeout_secs, is_paused)) = updated {
            self.broadcaster.broadcast(&ServerMessage::PromptTimerUpdated {
                prompt_id: prompt_id.to_string(),
                expires_at,
                timeout_secs,
                paused: is_paused,
            });
        }
    }

    fn sweep_expired_prompts(&self) {
        let now = Instant::now();
        let no_clients = self.broadcaster.client_count() == 0;
        let max_hold = Duration::from_secs(600); // 10-minute absolute safety cap
        let expired: Vec<PendingPrompt> = {
            let mut pending = self.pending_prompts.lock().unwrap();
            let mut flow_map = self.flow_to_prompt.lock().unwrap();
            let expired_ids: Vec<String> = pending
                .iter()
                .filter(|(_, p)| {
                    if no_clients {
                        return true;
                    }
                    if now.saturating_duration_since(p.created_instant) >= max_hold {
                        return true;
                    }
                    if p.paused || p.payload.timeout_secs == 0 {
                        return false;
                    }
                    p.expires_instant <= now
                })
                .map(|(id, _)| id.clone())
                .collect();
            let mut items = Vec::new();
            for id in expired_ids {
                if let Some(entry) = pending.remove(&id) {
                    flow_map.remove(&entry.flow_key);
                    items.push(entry);
                }
            }
            items
        };

        for entry in expired {
            let action = entry.payload.default_action;
            self.send_kernel_verdict(&entry.packet_ids, action);

            let reason = match action {
                Verdict::Deny => "timeout_auto_deny".to_string(),
                Verdict::Allow => "timeout_auto_allow".to_string(),
            };

            self.broadcaster.broadcast(&ServerMessage::PromptResolved {
                prompt_id: entry.payload.prompt_id.clone(),
                verdict: action,
                reason: reason.clone(),
            });

            let mut ev = entry.payload.event;
            ev.verdict = action;
            ev.verdict_reason = reason;
            self.record_and_broadcast_event(ev);
        }
    }

    fn resolve_all_pending_on_shutdown(&self) {
        let all: Vec<PendingPrompt> = {
            let mut pending = self.pending_prompts.lock().unwrap();
            let mut flow_map = self.flow_to_prompt.lock().unwrap();
            flow_map.clear();
            pending.drain().map(|(_, v)| v).collect()
        };
        for entry in all {
            self.send_kernel_verdict(&entry.packet_ids, Verdict::Allow);
        }
    }

    fn handle_client_connect(&self, client_id: u64) {
        self.broadcaster.send_to(
            client_id,
            &ServerMessage::Hello {
                version: DAEMON_VERSION.to_string(),
                config: self.current_config(),
                stats: self.stats(),
            },
        );
        let rules = self.rule_engine.lock().unwrap().list();
        self.broadcaster
            .send_to(client_id, &ServerMessage::RulesList { rules });

        if let Ok(events) = self.storage.query_events(200, None, None, None) {
            self.broadcaster
                .send_to(client_id, &ServerMessage::EventsHistory { events });
        }

        // Replay any currently pending prompts so newly connected UI sees them immediately
        let pending_payloads: Vec<PromptPayload> = self
            .pending_prompts
            .lock()
            .unwrap()
            .values()
            .map(|p| p.payload.clone())
            .collect();
        for prompt in pending_payloads {
            self.broadcaster
                .send_to(client_id, &ServerMessage::PromptRequest { prompt });
        }
    }

    fn handle_client_message(self: &Arc<Self>, client_id: u64, msg: ClientMessage) {
        match msg {
            ClientMessage::GetState => {
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::StateUpdate {
                        config: self.current_config(),
                        stats: self.stats(),
                    },
                );
            }
            ClientMessage::SetMode { mode, request_id } => {
                let mut cfg = self.config.write().unwrap();
                cfg.mode = mode;
                let cfg_clone = cfg.clone();
                drop(cfg);

                let _ = self.storage.save_config(&cfg_clone);

                // In live mode, pause removes nftables rules for zero overhead; unpause restores them
                if !self.simulation_mode {
                    if let Ok(mut nft) = self.nft_manager.lock() {
                        if mode == FirewallMode::Paused {
                            nft.teardown();
                        } else if !nft.is_active() {
                            if let Err(e) = nft.apply(
                                cfg_clone.nfqueue_num,
                                cfg_clone.dns_tap_queue_num,
                                cfg_clone.monitor_loopback,
                            ) {
                                warn!("Failed re-applying nftables on mode change: {e}");
                            }
                        }
                    }
                }

                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: format!("Mode diubah ke {:?}", mode),
                    },
                );
                self.broadcast_state();
            }
            ClientMessage::UpdateConfig { config, request_id } => {
                let prev_loopback = self.current_config().monitor_loopback;
                {
                    let mut cfg = self.config.write().unwrap();
                    *cfg = config.clone();
                }
                let _ = self.storage.save_config(&config);

                if !self.simulation_mode
                    && prev_loopback != config.monitor_loopback
                    && config.mode != FirewallMode::Paused
                {
                    if let Ok(mut nft) = self.nft_manager.lock() {
                        let _ = nft.apply(
                            config.nfqueue_num,
                            config.dns_tap_queue_num,
                            config.monitor_loopback,
                        );
                    }
                }

                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: "Konfigurasi berhasil disimpan".to_string(),
                    },
                );
                self.broadcast_state();
            }
            ClientMessage::SubmitDecision {
                decision,
                request_id,
            } => {
                let (ok, message) = match self.resolve_prompt(decision) {
                    Ok(m) => (true, m),
                    Err(e) => (false, e.to_string()),
                };
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok,
                        message,
                    },
                );
            }
            ClientMessage::ExtendPrompt { prompt_id, secs } => {
                self.extend_prompt(&prompt_id, secs);
            }
            ClientMessage::PausePrompt { prompt_id, paused } => {
                self.pause_prompt(&prompt_id, paused);
            }
            ClientMessage::GetRules => {
                let rules = self.rule_engine.lock().unwrap().list();
                self.broadcaster
                    .send_to(client_id, &ServerMessage::RulesList { rules });
            }
            ClientMessage::UpsertRule { rule, request_id } => {
                if rule.duration == RuleDuration::Always {
                    let _ = self.storage.upsert_rule(&rule);
                }
                let rules = {
                    let mut engine = self.rule_engine.lock().unwrap();
                    engine.upsert(rule);
                    engine.list()
                };
                self.broadcaster.broadcast(&ServerMessage::RulesList { rules });
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: "Aturan disimpan".to_string(),
                    },
                );
                self.broadcast_state();
            }
            ClientMessage::DeleteRule {
                rule_id,
                request_id,
            } => {
                let _ = self.storage.delete_rule(&rule_id);
                let rules = {
                    let mut engine = self.rule_engine.lock().unwrap();
                    engine.delete(&rule_id);
                    engine.list()
                };
                self.broadcaster.broadcast(&ServerMessage::RulesList { rules });
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: "Aturan dihapus".to_string(),
                    },
                );
                self.broadcast_state();
            }
            ClientMessage::ToggleRule {
                rule_id,
                enabled,
                request_id,
            } => {
                let updated = {
                    let mut engine = self.rule_engine.lock().unwrap();
                    engine.toggle(&rule_id, enabled)
                };
                if let Some(ref r) = updated {
                    if r.duration == RuleDuration::Always {
                        let _ = self.storage.upsert_rule(r);
                    }
                }
                let rules = self.rule_engine.lock().unwrap().list();
                self.broadcaster.broadcast(&ServerMessage::RulesList { rules });
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: "Status aturan diperbarui".to_string(),
                    },
                );
                self.broadcast_state();
            }
            ClientMessage::GetEvents {
                limit,
                search,
                verdict,
                direction,
            } => {
                if let Ok(events) =
                    self.storage
                        .query_events(limit, search.as_deref(), verdict, direction)
                {
                    self.broadcaster
                        .send_to(client_id, &ServerMessage::EventsHistory { events });
                }
            }
            ClientMessage::ClearEvents { request_id } => {
                let ok = self.storage.clear_events().is_ok();
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok,
                        message: if ok {
                            "Riwayat trafik dibersihkan".to_string()
                        } else {
                            "Gagal membersihkan riwayat".to_string()
                        },
                    },
                );
                self.broadcaster.broadcast(&ServerMessage::EventsHistory {
                    events: Vec::new(),
                });
            }
            ClientMessage::GetAppSummary => {
                if let Ok(apps) = self.storage.query_app_summary() {
                    self.broadcaster
                        .send_to(client_id, &ServerMessage::AppSummaryList { apps });
                }
            }
            ClientMessage::SyncThreatFeeds { request_id } => {
                let st = Arc::clone(self);
                let req_id = request_id.clone();
                thread::spawn(move || {
                    st.broadcast_state();
                    match st.threat_intel.sync_feeds() {
                        Ok((rows, now)) => {
                            let count = rows.len();
                            if let Err(e) = st.storage.replace_threat_indicators(&rows, now) {
                                warn!("Failed saving threat indicators to SQLite: {e}");
                            }
                            let _ = st
                                .storage
                                .save_setting("threat_last_sync", &now.to_string());
                            st.broadcaster.send_to(
                                client_id,
                                &ServerMessage::Ack {
                                    request_id: req_id,
                                    ok: true,
                                    message: format!(
                                        "Database Threat Intel diperbarui ({count} indikator aktif)"
                                    ),
                                },
                            );
                        }
                        Err(e) => {
                            st.broadcaster.send_to(
                                client_id,
                                &ServerMessage::Ack {
                                    request_id: req_id,
                                    ok: false,
                                    message: format!("Sinkronisasi gagal: {e}"),
                                },
                            );
                        }
                    }
                    st.broadcast_state();
                });
            }
            ClientMessage::AnalyzeEventWithAi {
                event,
                force_refresh,
                request_id,
            } => {
                let st = Arc::clone(self);
                let cfg = self.current_config();
                thread::spawn(move || {
                    let event_id = event.id.clone();
                    let (analysis, cache_key, fresh) = st.ai_analyst.analyze(
                        &event,
                        &cfg.gemini_api_key,
                        &cfg.gemini_model,
                        cfg.enable_ai_analysis,
                        force_refresh,
                    );
                    if fresh {
                        let _ = st
                            .storage
                            .upsert_ai_cache(&cache_key, &analysis, Utc::now().timestamp());
                    }
                    st.broadcaster.send_to(
                        client_id,
                        &ServerMessage::AiAnalysisResult {
                            event_id,
                            analysis,
                        },
                    );
                    st.broadcaster.send_to(
                        client_id,
                        &ServerMessage::Ack {
                            request_id,
                            ok: true,
                            message: "Analisis AI selesai".to_string(),
                        },
                    );
                    st.broadcast_state();
                });
            }
            ClientMessage::SimulateEvent {
                scenario,
                request_id,
            } => {
                let ev = self.build_simulated_event(scenario.as_deref().unwrap_or("suspicious"));
                self.evaluate_or_prompt(ev, None);
                self.broadcaster.send_to(
                    client_id,
                    &ServerMessage::Ack {
                        request_id,
                        ok: true,
                        message: "Event simulasi dipicu".to_string(),
                    },
                );
            }
        }
    }

    fn build_simulated_event(&self, scenario: &str) -> ConnectionEvent {
        let now = Utc::now();
        match scenario {
            "https_legit" => {
                let proc_info = ProcessInfo {
                    pid: Some(4821),
                    ppid: Some(2104),
                    name: "firefox".into(),
                    exe_path: "/usr/lib/firefox/firefox".into(),
                    exe_deleted: false,
                    cmdline: vec!["/usr/lib/firefox/firefox".into(), "--new-window".into()],
                    cwd: "/home/dimas".into(),
                    uid: Some(1000),
                    username: "dimas".into(),
                    gid: Some(1000),
                    groupname: "dimas".into(),
                    sha256: Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into()),
                    package_name: Some("firefox".into()),
                    ancestry: vec![
                        AncestorProcess {
                            pid: 2104,
                            name: "gnome-shell".into(),
                            exe_path: "/usr/bin/gnome-shell".into(),
                        },
                        AncestorProcess {
                            pid: 1,
                            name: "systemd".into(),
                            exe_path: "/usr/lib/systemd/systemd".into(),
                        },
                    ],
                };
                let geo = GeoInfo {
                    ip: "140.82.121.4".into(),
                    is_private: false,
                    network_scope: "Public Internet".into(),
                    country: Some("United States".into()),
                    country_code: Some("US".into()),
                    city: Some("San Francisco".into()),
                    isp: Some("GitHub, Inc.".into()),
                    org: Some("GitHub, Inc.".into()),
                    asn: Some("AS36459 GitHub, Inc.".into()),
                };
                let (risk_level, risk_reasons) =
                    assess_risk(Direction::Outbound, 443, Some("api.github.com"), &geo, &proc_info);
                let threat_intel = self.threat_intel.check(
                    "140.82.121.4".parse().unwrap(),
                    &[Some("api.github.com")],
                );
                ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now.timestamp(),
                    timestamp_iso: now.to_rfc3339(),
                    direction: Direction::Outbound,
                    protocol: Protocol::Tcp,
                    protocol_name: "tcp".into(),
                    ip_version: 4,
                    src_ip: "192.168.1.42".into(),
                    src_port: 53412,
                    dst_ip: "140.82.121.4".into(),
                    dst_port: 443,
                    interface: "wlp0s20f3".into(),
                    service_name: Some("https".into()),
                    hostname: Some("api.github.com".into()),
                    hostname_source: Some("dns_cache".into()),
                    tls_sni: Some("api.github.com".into()),
                    reverse_dns: Some("lb-140-82-121-4-iad.github.com".into()),
                    geo,
                    process: proc_info,
                    risk_level,
                    risk_reasons,
                    threat_intel,
                    ai_analysis: None,
                    verdict: Verdict::Allow,
                    verdict_reason: String::new(),
                    matched_rule_id: None,
                    packet_len: 60,
                }
            }
            "threat_c2" => {
                let proc_info = ProcessInfo {
                    pid: Some(18422),
                    ppid: Some(7402),
                    name: "python3".into(),
                    exe_path: "/usr/bin/python3.14".into(),
                    exe_deleted: false,
                    cmdline: vec!["python3".into(), "/tmp/sync_helper.py".into()],
                    cwd: "/tmp".into(),
                    uid: Some(1000),
                    username: "dimas".into(),
                    gid: Some(1000),
                    groupname: "dimas".into(),
                    sha256: Some("4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce".into()),
                    package_name: Some("python3.14-minimal".into()),
                    ancestry: vec![AncestorProcess {
                        pid: 7402,
                        name: "bash".into(),
                        exe_path: "/usr/bin/bash".into(),
                    }],
                };
                let geo = GeoInfo {
                    ip: "198.51.100.66".into(),
                    is_private: false,
                    network_scope: "Public Internet".into(),
                    country: Some("Unknown".into()),
                    country_code: Some("XX".into()),
                    city: None,
                    isp: Some("Malicious Test Botnet Hosting".into()),
                    org: Some("Simulated Feodo C2 Node".into()),
                    asn: Some("AS64500 Test-C2".into()),
                };
                let threat_intel = self.threat_intel.check(
                    "198.51.100.66".parse().unwrap(),
                    &[Some("c2-malware-test.watchdog.invalid")],
                );
                let mut risk_reasons = vec![format!(
                    "ANCAMAN THREAT INTEL: {}",
                    threat_intel.description
                )];
                risk_reasons.push("Menghubungi IP/domain yang cocok dengan daftar Botnet C2".into());
                ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now.timestamp(),
                    timestamp_iso: now.to_rfc3339(),
                    direction: Direction::Outbound,
                    protocol: Protocol::Tcp,
                    protocol_name: "tcp".into(),
                    ip_version: 4,
                    src_ip: "192.168.1.42".into(),
                    src_port: 51190,
                    dst_ip: "198.51.100.66".into(),
                    dst_port: 443,
                    interface: "wlp0s20f3".into(),
                    service_name: Some("https".into()),
                    hostname: Some("c2-malware-test.watchdog.invalid".into()),
                    hostname_source: Some("dns_cache".into()),
                    tls_sni: Some("c2-malware-test.watchdog.invalid".into()),
                    reverse_dns: None,
                    geo,
                    process: proc_info,
                    risk_level: RiskLevel::High,
                    risk_reasons,
                    threat_intel,
                    ai_analysis: None,
                    verdict: Verdict::Deny,
                    verdict_reason: String::new(),
                    matched_rule_id: None,
                    packet_len: 60,
                }
            }
            "inbound_ssh" => {
                let proc_info = ProcessInfo {
                    pid: Some(912),
                    ppid: Some(1),
                    name: "sshd".into(),
                    exe_path: "/usr/sbin/sshd".into(),
                    exe_deleted: false,
                    cmdline: vec!["sshd: /usr/sbin/sshd -D".into()],
                    cwd: "/".into(),
                    uid: Some(0),
                    username: "root".into(),
                    gid: Some(0),
                    groupname: "root".into(),
                    sha256: Some("8a4d2c71f89b44a10f921a0983b1c0a28f092c88e73a1bc2100d48a77e12c301".into()),
                    package_name: Some("openssh-server".into()),
                    ancestry: vec![AncestorProcess {
                        pid: 1,
                        name: "systemd".into(),
                        exe_path: "/usr/lib/systemd/systemd".into(),
                    }],
                };
                let geo = GeoInfo {
                    ip: "185.220.101.45".into(),
                    is_private: false,
                    network_scope: "Public Internet".into(),
                    country: Some("Germany".into()),
                    country_code: Some("DE".into()),
                    city: Some("Frankfurt".into()),
                    isp: Some("Zwiebelfreunde e.V.".into()),
                    org: Some("Tor Exit Node".into()),
                    asn: Some("AS205100 F3 Netze e.V.".into()),
                };
                let (risk_level, risk_reasons) =
                    assess_risk(Direction::Inbound, 22, None, &geo, &proc_info);
                let threat_intel = self
                    .threat_intel
                    .check("185.220.101.45".parse().unwrap(), &[]);
                ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now.timestamp(),
                    timestamp_iso: now.to_rfc3339(),
                    direction: Direction::Inbound,
                    protocol: Protocol::Tcp,
                    protocol_name: "tcp".into(),
                    ip_version: 4,
                    src_ip: "185.220.101.45".into(),
                    src_port: 41892,
                    dst_ip: "192.168.1.42".into(),
                    dst_port: 22,
                    interface: "wlp0s20f3".into(),
                    service_name: Some("ssh".into()),
                    hostname: None,
                    hostname_source: None,
                    tls_sni: None,
                    reverse_dns: Some("tor-exit-45.example.net".into()),
                    geo,
                    process: proc_info,
                    risk_level,
                    risk_reasons,
                    threat_intel,
                    ai_analysis: None,
                    verdict: Verdict::Deny,
                    verdict_reason: String::new(),
                    matched_rule_id: None,
                    packet_len: 60,
                }
            }
            _ => {
                // High-risk suspicious binary from /tmp
                let proc_info = ProcessInfo {
                    pid: Some(13904),
                    ppid: Some(7402),
                    name: ".sys-updater".into(),
                    exe_path: "/tmp/.sys-updater".into(),
                    exe_deleted: true,
                    cmdline: vec![
                        "/tmp/.sys-updater".into(),
                        "--beacon".into(),
                        "45.133.1.92:4444".into(),
                    ],
                    cwd: "/tmp".into(),
                    uid: Some(1000),
                    username: "dimas".into(),
                    gid: Some(1000),
                    groupname: "dimas".into(),
                    sha256: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into()),
                    package_name: None,
                    ancestry: vec![
                        AncestorProcess {
                            pid: 7402,
                            name: "bash".into(),
                            exe_path: "/usr/bin/bash".into(),
                        },
                        AncestorProcess {
                            pid: 2104,
                            name: "gnome-terminal-server".into(),
                            exe_path: "/usr/libexec/gnome-terminal-server".into(),
                        },
                    ],
                };
                let geo = GeoInfo {
                    ip: "45.133.1.92".into(),
                    is_private: false,
                    network_scope: "Public Internet".into(),
                    country: Some("Netherlands".into()),
                    country_code: Some("NL".into()),
                    city: Some("Amsterdam".into()),
                    isp: Some("Unknown Hosting BV".into()),
                    org: Some("Bulletproof VPS".into()),
                    asn: Some("AS49870 Hosting Ltd".into()),
                };
                let (risk_level, risk_reasons) =
                    assess_risk(Direction::Outbound, 4444, None, &geo, &proc_info);
                let threat_intel = self
                    .threat_intel
                    .check("45.133.1.92".parse().unwrap(), &[]);
                ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now.timestamp(),
                    timestamp_iso: now.to_rfc3339(),
                    direction: Direction::Outbound,
                    protocol: Protocol::Tcp,
                    protocol_name: "tcp".into(),
                    ip_version: 4,
                    src_ip: "192.168.1.42".into(),
                    src_port: 49182,
                    dst_ip: "45.133.1.92".into(),
                    dst_port: 4444,
                    interface: "wlp0s20f3".into(),
                    service_name: None,
                    hostname: None,
                    hostname_source: None,
                    tls_sni: None,
                    reverse_dns: None,
                    geo,
                    process: proc_info,
                    risk_level,
                    risk_reasons,
                    threat_intel,
                    ai_analysis: None,
                    verdict: Verdict::Deny,
                    verdict_reason: String::new(),
                    matched_rule_id: None,
                    packet_len: 74,
                }
            }
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let args = Args::parse();

    // Register SIGINT and SIGTERM for clean nftables & socket teardown
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let db_path = args.data_dir.join("watchdog.db");
    let storage = Storage::open(&db_path)?;
    info!("Opened WatchDog SQLite database at {:?}", db_path);

    let mut config = storage.load_config().unwrap_or_default();
    if let Some(ref m) = args.mode {
        config.mode = match m.to_lowercase().as_str() {
            "auto_pilot" | "autopilot" => FirewallMode::AutoPilot,
            "smart_guard" | "smartguard" => FirewallMode::SmartGuard,
            "monitor" => FirewallMode::Monitor,
            "paused" => FirewallMode::Paused,
            _ => FirewallMode::Interactive,
        };
    }

    let saved_rules = storage.load_rules().unwrap_or_default();
    info!("Loaded {} permanent firewall rules", saved_rules.len());

    let enricher = Enricher::new();
    if let Ok(cached_geos) = storage.load_geo_cache() {
        let count = cached_geos.len();
        for g in cached_geos {
            enricher.seed_geo_cache(g);
        }
        info!("Seeded {count} cached GeoIP entries from SQLite");
    }

    let threat_intel = ThreatIntelEngine::new();
    let last_threat_sync = storage
        .load_setting("threat_last_sync")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if let Ok(rows) = storage.load_threat_indicators() {
        let count = rows.len();
        threat_intel.load_from_rows(rows, last_threat_sync);
        info!("Loaded {count} Threat Intelligence indicators from SQLite");
    }

    let ai_analyst = AiAnalyst::new();
    if let Ok(ai_rows) = storage.load_ai_cache() {
        let count = ai_rows.len();
        ai_analyst.seed_cache(ai_rows);
        info!("Seeded {count} cached AI Risk Analyst entries from SQLite");
    }

    let broadcaster = Arc::new(IpcBroadcaster::new());
    let state = Arc::new(DaemonState {
        config: RwLock::new(config.clone()),
        rule_engine: Mutex::new(RuleEngine::new(saved_rules)),
        storage,
        dns_cache: DnsCache::new(10_000),
        enricher,
        threat_intel,
        ai_analyst,
        proc_resolver: ProcessResolver::new(),
        broadcaster: Arc::clone(&broadcaster),
        pending_prompts: Mutex::new(HashMap::new()),
        flow_to_prompt: Mutex::new(HashMap::new()),
        verdict_sender: Mutex::new(None),
        nft_manager: Mutex::new(NftManager::new()),
        allowed_count: AtomicU64::new(0),
        denied_count: AtomicU64::new(0),
        auto_allowed_count: AtomicU64::new(0),
        threat_blocked_count: AtomicU64::new(0),
        prompted_count: AtomicU64::new(0),
        last_state_broadcast: Mutex::new(Instant::now()),
        started_at: Instant::now(),
        simulation_mode: args.simulate,
    });

    // Background Threat Intelligence auto-sync (non-blocking; syncs if stale > 12h and not --simulate)
    if !args.simulate && config.enable_threat_intel {
        let sync_state = Arc::clone(&state);
        let stale = Utc::now().timestamp() - last_threat_sync > 12 * 3600;
        if stale {
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(3));
                info!("Starting background Threat Intelligence feed sync...");
                match sync_state.threat_intel.sync_feeds() {
                    Ok((rows, now)) => {
                        let _ = sync_state.storage.replace_threat_indicators(&rows, now);
                        let _ = sync_state
                            .storage
                            .save_setting("threat_last_sync", &now.to_string());
                        sync_state.broadcast_state();
                    }
                    Err(e) => warn!("Background threat feed sync skipped/failed: {e}"),
                }
            });
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));

    // Open NFQUEUE sockets FIRST (before binding/replacing the IPC socket!)
    // so a duplicate watchdogd instance fails immediately without disrupting the active daemon's socket.
    let live_queues = if !args.simulate {
        info!(
            "Starting live NFQUEUE interception (main_queue={}, dns_tap_queue={})",
            config.nfqueue_num, config.dns_tap_queue_num
        );
        let main_nfq = NfQueue::open(config.nfqueue_num, 2048, 4096)?;
        let dns_nfq = NfQueue::open(config.dns_tap_queue_num, 2048, 2048)?;
        Some((main_nfq, dns_nfq))
    } else {
        None
    };

    // Start Unix Domain Socket IPC server
    let ipc_state_connect = Arc::clone(&state);
    let ipc_state_msg = Arc::clone(&state);
    let ipc_handle = start_ipc_server(
        args.socket.clone(),
        Arc::clone(&shutdown),
        Arc::clone(&broadcaster),
        Arc::new(move |cid| ipc_state_connect.handle_client_connect(cid)),
        Arc::new(move |cid, msg| ipc_state_msg.handle_client_message(cid, msg)),
    )?;

    // Start prompt timeout sweeper & periodic DB maintenance thread
    let sweeper_state = Arc::clone(&state);
    let sweeper_shutdown = Arc::clone(&shutdown);
    let sweeper_handle = thread::spawn(move || {
        let mut tick: u64 = 0;
        while !sweeper_shutdown.load(Ordering::Relaxed) {
            sweeper_state.sweep_expired_prompts();
            tick += 1;
            if tick % 2400 == 0 {
                // Every ~10 minutes, prune events keeping newest 25,000
                let _ = sweeper_state.storage.prune_old_events(25_000);
            }
            thread::sleep(Duration::from_millis(250));
        }
    });

    // Start live NFQUEUE interception unless --simulate was passed
    let mut worker_handles = Vec::new();
    if let Some((main_nfq, dns_nfq)) = live_queues {

        {
            let mut vs = state.verdict_sender.lock().unwrap();
            *vs = Some(main_nfq.verdict_sender());
        }

        if config.mode != FirewallMode::Paused {
            let mut nft = state.nft_manager.lock().unwrap();
            if let Err(e) = nft.apply(
                config.nfqueue_num,
                config.dns_tap_queue_num,
                config.monitor_loopback,
            ) {
                error!("Failed to apply nftables rules: {e}");
                return Err(e);
            }
        }

        // Thread 1: Passive DNS response sniffer (instant NF_ACCEPT)
        let dns_state = Arc::clone(&state);
        let dns_sd = Arc::clone(&shutdown);
        worker_handles.push(thread::spawn(move || {
            let sender = dns_nfq.verdict_sender();
            let mut buf = vec![0u8; 65536];
            while !dns_sd.load(Ordering::Relaxed) {
                match dns_nfq.recv_packets(&mut buf) {
                    Ok(packets) => {
                        for pkt in packets {
                            // Always accept DNS replies immediately so resolution never stalls
                            let _ = sender.send_verdict(pkt.packet_id, Verdict::Allow);
                            if let Some(parsed) = ParsedPacket::parse(&pkt.payload) {
                                let l4 = parsed.l4_payload(&pkt.payload);
                                for ans in parse_dns_response(l4) {
                                    dns_state.dns_cache.insert(ans.ip, ans.domain, ans.ttl_secs);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if !dns_sd.load(Ordering::Relaxed) {
                            warn!("DNS tap NFQUEUE error: {e}");
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            }
        }));

        // Thread 2: Bounded 8-worker packet processing pool (prevents thread/RAM explosions!)
        let (pkt_tx, pkt_rx) = mpsc::sync_channel::<NfqPacket>(512);
        let shared_rx = Arc::new(Mutex::new(pkt_rx));
        for _ in 0..8 {
            let rx = Arc::clone(&shared_rx);
            let st = Arc::clone(&state);
            let sd = Arc::clone(&shutdown);
            worker_handles.push(thread::spawn(move || {
                while !sd.load(Ordering::Relaxed) {
                    let pkt_opt = {
                        let guard = rx.lock().unwrap();
                        guard.recv_timeout(Duration::from_millis(250)).ok()
                    };
                    if let Some(pkt) = pkt_opt {
                        st.handle_nfq_packet(pkt);
                    }
                }
            }));
        }

        // NFQUEUE reader loop feeds the bounded pool (fail-open if saturated)
        let main_sd = Arc::clone(&shutdown);
        let main_sender = main_nfq.verdict_sender();
        worker_handles.push(thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !main_sd.load(Ordering::Relaxed) {
                match main_nfq.recv_packets(&mut buf) {
                    Ok(packets) => {
                        for pkt in packets {
                            let pid = pkt.packet_id;
                            if let Err(mpsc::TrySendError::Full(_)) = pkt_tx.try_send(pkt) {
                                // Fail-open under extreme burst so network never stalls
                                let _ = main_sender.send_verdict(pid, Verdict::Allow);
                            }
                        }
                    }
                    Err(e) => {
                        if !main_sd.load(Ordering::Relaxed) {
                            warn!("Main NFQUEUE error: {e}");
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            }
        }));
    } else {
        info!("Running in SIMULATION mode (no root/NFQUEUE). Use UI 'Simulasi Trafik' to test.");
    }

    info!("WatchDog daemon v{} ready (mode={:?})", DAEMON_VERSION, config.mode);

    // Wait for SIGINT / SIGTERM
    while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(150));
    }

    info!("Shutdown signal received — tearing down WatchDog cleanly...");
    shutdown.store(true, Ordering::SeqCst);

    // Teardown nftables immediately so traffic flows unobstructed
    if let Ok(mut nft) = state.nft_manager.lock() {
        nft.teardown();
    }
    state.resolve_all_pending_on_shutdown();

    for h in worker_handles {
        let _ = h.join();
    }
    let _ = sweeper_handle.join();
    let _ = ipc_handle.join();
    cleanup_socket(&args.socket);

    info!("WatchDog daemon stopped cleanly.");
    Ok(())
}
