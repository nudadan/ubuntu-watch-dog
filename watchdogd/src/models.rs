use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Outbound => "outbound",
            Direction::Inbound => "inbound",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

impl Protocol {
    pub fn from_ip_proto(proto: u8) -> Self {
        match proto {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            1 => Protocol::Icmp,
            58 => Protocol::Icmpv6,
            other => Protocol::Other(other),
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            Protocol::Tcp => "tcp".to_string(),
            Protocol::Udp => "udp".to_string(),
            Protocol::Icmp => "icmp".to_string(),
            Protocol::Icmpv6 => "icmpv6".to_string(),
            Protocol::Other(p) => format!("proto-{p}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Non-technical friendly: auto-allows verified low-risk + safe LAN, auto-blocks confirmed Threat Intel,
    /// runs AI triage on medium risk, prompts user only on High risk or AI-uncertain traffic.
    AutoPilot,
    /// Balanced: auto-allows verified OS/low-risk + safe LAN, prompts user on Medium & High risk.
    SmartGuard,
    /// Strict interactive: prompts user for every unknown connection; fail-safe auto-deny on timeout.
    Interactive,
    /// Log and enrich everything without blocking any packet.
    Monitor,
    /// Bypass all interception temporarily.
    Paused,
}

impl Default for FirewallMode {
    fn default() -> Self {
        FirewallMode::AutoPilot
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDuration {
    Once,
    UntilReboot,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    AppHostPort,
    AppHost,
    AppOnly,
    HostPort,
    HostOnly,
    PortOnly,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDirection {
    Any,
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AncestorProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    pub exe_deleted: bool,
    pub cmdline: Vec<String>,
    pub cwd: String,
    pub uid: Option<u32>,
    pub username: String,
    pub gid: Option<u32>,
    pub groupname: String,
    pub sha256: Option<String>,
    pub package_name: Option<String>,
    pub ancestry: Vec<AncestorProcess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoInfo {
    pub ip: String,
    pub is_private: bool,
    pub network_scope: String,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatIntelMatch {
    pub matched: bool,
    pub feed: String,
    pub category: String,
    pub indicator: String,
    pub severity: String, // "critical" | "high" | "medium" | "clean"
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiAnalysis {
    /// "gemini" | "local_heuristic"
    pub provider: String,
    pub model: String,
    /// "allow" | "review" | "deny"
    pub verdict: String,
    /// 0 (very safe) .. 100 (critical threat)
    pub risk_score: u8,
    pub summary: String,
    pub explanation: String,
    pub recommended_scope: String,
    pub cached: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub id: String,
    pub timestamp: i64,
    pub timestamp_iso: String,
    pub direction: Direction,
    pub protocol: Protocol,
    pub protocol_name: String,
    pub ip_version: u8,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub interface: String,
    pub service_name: Option<String>,
    pub hostname: Option<String>,
    pub hostname_source: Option<String>,
    pub tls_sni: Option<String>,
    pub reverse_dns: Option<String>,
    pub geo: GeoInfo,
    pub process: ProcessInfo,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
    #[serde(default)]
    pub threat_intel: ThreatIntelMatch,
    #[serde(default)]
    pub ai_analysis: Option<AiAnalysis>,
    pub verdict: Verdict,
    pub verdict_reason: String,
    pub matched_rule_id: Option<String>,
    pub packet_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: Verdict,
    pub duration: RuleDuration,
    pub direction: RuleDirection,
    pub scope: RuleScope,
    pub exe_path: Option<String>,
    pub process_name: Option<String>,
    pub dest_host: Option<String>,
    pub dest_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub protocol: Option<String>,
    pub uid: Option<u32>,
    pub priority: i32,
    pub created_at: i64,
    pub hit_count: u64,
    pub last_hit_at: Option<i64>,
    pub notes: String,
}

fn default_true() -> bool {
    true
}

fn default_gemini_model() -> String {
    "gemini-3.8-flash".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub mode: FirewallMode,
    pub prompt_timeout_secs: u64,
    pub timeout_action: Verdict,
    pub no_ui_action: Verdict,
    pub monitor_loopback: bool,
    pub enable_geoip: bool,
    pub enable_reverse_dns: bool,
    pub nfqueue_num: u16,
    pub dns_tap_queue_num: u16,
    // --- WatchDog v2 Smart Guard, Threat Intel & AI fields ---
    #[serde(default = "default_true")]
    pub auto_block_threats: bool,
    #[serde(default = "default_true")]
    pub enable_threat_intel: bool,
    #[serde(default = "default_true")]
    pub enable_ai_analysis: bool,
    #[serde(default)]
    pub gemini_api_key: String,
    #[serde(default = "default_gemini_model")]
    pub gemini_model: String,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            mode: FirewallMode::AutoPilot,
            prompt_timeout_secs: 60,
            timeout_action: Verdict::Deny,
            no_ui_action: Verdict::Allow,
            monitor_loopback: false,
            enable_geoip: true,
            enable_reverse_dns: true,
            nfqueue_num: 5744,
            dns_tap_queue_num: 5745,
            auto_block_threats: true,
            enable_threat_intel: true,
            enable_ai_analysis: true,
            gemini_api_key: String::new(),
            gemini_model: default_gemini_model(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatFeedStats {
    pub total_ips: usize,
    pub total_cidrs: usize,
    pub total_domains: usize,
    pub last_sync_ts: i64,
    pub feeds_loaded: Vec<String>,
    pub syncing: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonStats {
    pub allowed_count: u64,
    pub denied_count: u64,
    pub auto_allowed_count: u64,
    pub threat_blocked_count: u64,
    pub prompted_count: u64,
    pub pending_prompts: usize,
    pub active_rules: usize,
    pub dns_cache_entries: usize,
    pub geo_cache_entries: usize,
    pub ai_cache_entries: usize,
    pub threat_stats: ThreatFeedStats,
    pub uptime_secs: u64,
    pub simulation_mode: bool,
    pub nft_active: bool,
    pub connected_clients: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptPayload {
    pub prompt_id: String,
    pub timeout_secs: u64,
    pub expires_at: i64,
    pub default_action: Verdict,
    pub event: ConnectionEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptDecision {
    pub prompt_id: String,
    pub action: Verdict,
    pub duration: RuleDuration,
    pub scope: RuleScope,
    #[serde(default)]
    pub custom_rule_name: Option<String>,
    #[serde(default)]
    pub direction: Option<RuleDirection>,
}

/// Messages sent from Daemon -> UI Client (newline-delimited JSON)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Hello {
        version: String,
        config: DaemonConfig,
        stats: DaemonStats,
    },
    PromptRequest {
        prompt: PromptPayload,
    },
    PromptResolved {
        prompt_id: String,
        verdict: Verdict,
        reason: String,
    },
    PromptTimerUpdated {
        prompt_id: String,
        expires_at: i64,
        timeout_secs: u64,
        paused: bool,
    },
    ConnectionEvent {
        event: ConnectionEvent,
    },
    StateUpdate {
        config: DaemonConfig,
        stats: DaemonStats,
    },
    RulesList {
        rules: Vec<FirewallRule>,
    },
    EventsHistory {
        events: Vec<ConnectionEvent>,
    },
    AppSummaryList {
        apps: Vec<AppSummary>,
    },
    AiAnalysisResult {
        event_id: String,
        analysis: AiAnalysis,
    },
    Ack {
        request_id: Option<String>,
        ok: bool,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSummary {
    pub exe_path: String,
    pub process_name: String,
    pub package_name: Option<String>,
    pub total_connections: u64,
    pub allowed_count: u64,
    pub denied_count: u64,
    pub unique_hosts: u64,
    pub last_seen: i64,
}

/// Messages sent from UI Client -> Daemon (newline-delimited JSON)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    GetState,
    SetMode {
        mode: FirewallMode,
        #[serde(default)]
        request_id: Option<String>,
    },
    UpdateConfig {
        config: DaemonConfig,
        #[serde(default)]
        request_id: Option<String>,
    },
    SubmitDecision {
        decision: PromptDecision,
        #[serde(default)]
        request_id: Option<String>,
    },
    ExtendPrompt {
        prompt_id: String,
        secs: u64,
    },
    PausePrompt {
        prompt_id: String,
        paused: bool,
    },
    GetRules,
    UpsertRule {
        rule: FirewallRule,
        #[serde(default)]
        request_id: Option<String>,
    },
    DeleteRule {
        rule_id: String,
        #[serde(default)]
        request_id: Option<String>,
    },
    ToggleRule {
        rule_id: String,
        enabled: bool,
        #[serde(default)]
        request_id: Option<String>,
    },
    GetEvents {
        #[serde(default = "default_events_limit")]
        limit: usize,
        #[serde(default)]
        search: Option<String>,
        #[serde(default)]
        verdict: Option<Verdict>,
        #[serde(default)]
        direction: Option<Direction>,
    },
    ClearEvents {
        #[serde(default)]
        request_id: Option<String>,
    },
    GetAppSummary,
    SyncThreatFeeds {
        #[serde(default)]
        request_id: Option<String>,
    },
    AnalyzeEventWithAi {
        event: ConnectionEvent,
        #[serde(default)]
        force_refresh: bool,
        #[serde(default)]
        request_id: Option<String>,
    },
    /// Trigger a synthetic connection event for testing/demo
    SimulateEvent {
        #[serde(default)]
        scenario: Option<String>,
        #[serde(default)]
        request_id: Option<String>,
    },
}

fn default_events_limit() -> usize {
    250
}
