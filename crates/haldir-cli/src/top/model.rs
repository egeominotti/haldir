use haldir_core::CoordinatedCampaign;
use haldir_storage::StoreCounts;
use serde::Serialize;

/// Parsed Prometheus counters and gauges exposed by Haldir's `/metrics` endpoint.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct MetricsSnapshot {
    pub runtime_up: Option<f64>,
    pub daemon_version: Option<String>,
    pub config_reloads: u64,
    pub config_reload_failures: u64,
    pub config_restart_required: Option<u64>,
    pub rehydrated_enforcements: u64,
    pub check_allow: u64,
    pub check_tarpit: u64,
    pub check_block: u64,
    pub inline_fail_open: u64,
    pub inline_shed: u64,
    pub tarpit_shed: u64,
    pub vlm_trap_trips: u64,
    pub mcp_bait_trips: u64,
    pub waf_bridge_alerts: u64,
    pub waf_coraza: u64,
    pub waf_modsecurity: u64,
    pub waf_cloudflare: u64,
    pub waf_other: u64,
    pub waf_action_tarpit: u64,
    pub waf_action_drop: u64,
    pub waf_detections: u64,
    pub waf_sqli: u64,
    pub waf_xss: u64,
    pub waf_shell: u64,
    pub waf_xxe: u64,
    pub waf_ssti: u64,
    pub waf_nosqli: u64,
    pub waf_proto: u64,
    pub waf_rate: u64,
    pub waf_probe: u64,
    pub waf_login: u64,
    pub response_dlp_blocks: u64,
    pub internal_api_decoys: u64,
    pub decoy_service_events: u64,
    pub decoy_redis: u64,
    pub decoy_mysql: u64,
    pub decoy_elastic: u64,
    pub decoy_postgres: u64,
    pub http3_requests: u64,
    pub websocket_upgrades: u64,
    pub llm_calls_http: u64,
    pub llm_calls_ssh: u64,
    pub xdp_pass_v4: u64,
    pub xdp_drop_v4: u64,
    pub xdp_tarpit_pass_v4: u64,
    pub xdp_pass_v6: u64,
    pub xdp_drop_v6: u64,
    pub xdp_tarpit_pass_v6: u64,
    pub exploit_traps: u64,
    pub ingest_canary_trips: u64,
    pub ingest_auth_failed: u64,
    pub persist_dropped: u64,
    pub ssh_tarpit_sessions: u64,
    pub ssh_lateral_movement: u64,
    pub ssh_tarpit_shed: u64,
    pub ssh_connections_shed: u64,
    pub ssh_sessions_shed: u64,
    pub ssh_proxy_v2_rejected: u64,
    pub ssh_sanitizer_blocked: u64,
    pub http_connections_shed: u64,
    pub proxy_v2_rejected: u64,
    pub tls_handshake_errors: u64,
    pub tetragon_events: u64,
    pub tetragon_trips: u64,
    pub tetragon_reconnects: u64,
    pub enforcer_ok: u64,
    pub enforcer_err: u64,
    pub enforcer_xdp_ok: u64,
    pub enforcer_cloudflare_ok: u64,
    pub enforcer_crowdsec_ok: u64,
    pub enforcer_alert_ok: u64,
    pub enforcer_peer_ok: u64,
    pub peer_sync_applied: u64,
    pub peer_pq_verified: u64,
    pub peer_anti_entropy_synced: u64,
    pub peer_self_heal_requeued: u64,
    pub peer_revoked_rejected: u64,
    pub peer_unban_received: u64,
    pub outbox_dead_letter_metric: u64,
    pub landlock_enforced: Option<f64>,
    pub sentinel_connected: Option<f64>,
    pub sentinel_events_sent: u64,
    pub sentinel_events_dropped: u64,
    pub sentinel_verdicts: u64,
    pub sentinel_verdict_rejected: u64,
    pub exploit_by_kind: Vec<(String, u64)>,
}

/// One active delivered enforcement row formatted for the Active Bans table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BanRow {
    pub id: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub created: String,
}

impl BanRow {
    /// Address, session and network tarpits alike: all of them hold an actor in the maze.
    pub fn is_tarpit(&self) -> bool {
        self.action.starts_with("tarpit")
    }
}

/// One structured audit event formatted for the scrollable Live Event Stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EventRow {
    pub timestamp_ms: u64,
    pub time: String,
    pub decision: String,
    pub actor_class: String,
    pub actor: String,
    pub reason: String,
    pub shadow_mode: bool,
}

/// Optional snapshot queried from Haldir's SQLite WAL database.
#[derive(Debug, Clone, Default)]
pub struct StoreSnapshot {
    pub counts: StoreCounts,
    pub active_enforcements: usize,
    pub recent_events: Vec<String>,
    pub coordinated_campaigns: Vec<CoordinatedCampaign>,
    pub unreadable_events: usize,
}

impl StoreSnapshot {
    /// Tells the operator that the event list has gaps.
    pub(crate) fn note(&self) -> Option<String> {
        (self.unreadable_events > 0).then(|| {
            format!(
                "{} saved events left out: this version cannot read them (damaged, or saved by a newer version)",
                self.unreadable_events
            )
        })
    }
}

/// Extended store payload used by the interactive `ratatui` dashboard.
#[derive(Debug, Clone, Default)]
pub struct StoreView {
    pub summary: StoreSnapshot,
    pub ban_rows: Vec<BanRow>,
    pub event_rows: Vec<EventRow>,
    pub coordinated_campaigns: Vec<CoordinatedCampaign>,
}

/// Progress telemetry for the self-contained deterministic zero-LLM maze demo.
#[derive(Debug, Clone, Default)]
pub struct MazeProgress {
    pub step: usize,
    pub total_steps: usize,
    pub remaining_fake_links: usize,
    pub llm_calls: u64,
    pub upstream_hits: u64,
    pub bait_comment: Option<String>,
    pub entry_trap_path: Option<String>,
    pub last_node_path: Option<String>,
}

/// Complete view model rendered by [`crate::top::plain::render_dashboard`].
#[derive(Debug, Clone)]
pub struct DashboardState {
    pub title: String,
    pub online: bool,
    pub mode_label: String,
    pub source_label: String,
    pub error_note: Option<String>,
    pub metrics: MetricsSnapshot,
    pub store: Option<StoreSnapshot>,
    pub maze: Option<MazeProgress>,
    pub events: Vec<String>,
}
