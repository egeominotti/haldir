use std::collections::BTreeMap;

use super::state::MetricsSnapshot;

/// Parses Prometheus exposition text into a [`MetricsSnapshot`], including `v0.2.0`
/// Cilium Tetragon, per-kind exploit trap, and enforcer delivery counters.
pub fn parse_prometheus_metrics(text: &str) -> MetricsSnapshot {
    let mut s = MetricsSnapshot::default();
    let mut exploit_kinds: BTreeMap<String, u64> = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, labels, value)) = parse_sample_line(line) else {
            continue;
        };
        if !value.is_finite() || value < 0.0 {
            continue;
        }
        let n = f64_to_u64_sat(value);
        let add = |slot: &mut u64| *slot = slot.saturating_add(n);
        match name {
            "haldir_runtime_up" => s.runtime_up = Some(value),
            "haldir_build_info" => s.daemon_version = extract_label(labels, "version").map(str::to_owned),
            "haldir_config_reloads_total" => add(&mut s.config_reloads),
            "haldir_config_reload_failed_total" => add(&mut s.config_reload_failures),
            "haldir_config_restart_required" => s.config_restart_required = Some(n),
            "haldir_shadow_mode" => s.shadow_mode = Some(n > 0),
            "haldir_rehydrated_enforcements_total" => add(&mut s.rehydrated_enforcements),
            "haldir_check_decisions_total" => match extract_label(labels, "decision") {
                Some("allow") => add(&mut s.check_allow),
                Some("tarpit") => add(&mut s.check_tarpit),
                Some("block") => add(&mut s.check_block),
                _ => {}
            },
            "haldir_inline_fail_open_total" => add(&mut s.inline_fail_open),
            "haldir_inline_shed_total" => add(&mut s.inline_shed),
            "haldir_tarpit_shed_total" => add(&mut s.tarpit_shed),
            "haldir_vlm_trap_trips_total" => add(&mut s.vlm_trap_trips),
            "haldir_mcp_bait_trips_total" => add(&mut s.mcp_bait_trips),
            "haldir_waf_bridge_alerts_total" => {
                add(&mut s.waf_bridge_alerts);
                match extract_label(labels, "source") {
                    Some("coraza") => add(&mut s.waf_coraza),
                    Some("modsecurity") => add(&mut s.waf_modsecurity),
                    Some("cloudflare") => add(&mut s.waf_cloudflare),
                    _ => add(&mut s.waf_other),
                }
                match extract_label(labels, "action") {
                    Some("tarpit") => add(&mut s.waf_action_tarpit),
                    Some("drop") => add(&mut s.waf_action_drop),
                    _ => {}
                }
            }
            "haldir_waf_detections_total" => {
                add(&mut s.waf_detections);
                match extract_label(labels, "kind") {
                    Some("syntactic_sqli" | "sqli") => add(&mut s.waf_sqli),
                    Some("syntactic_xss" | "xss") => add(&mut s.waf_xss),
                    Some("syntactic_shell" | "shell") => add(&mut s.waf_shell),
                    Some("syntactic_xxe" | "xxe") => add(&mut s.waf_xxe),
                    Some("syntactic_ssti" | "ssti") => add(&mut s.waf_ssti),
                    Some("syntactic_nosqli" | "nosqli") => add(&mut s.waf_nosqli),
                    Some("protocol_anomaly" | "proto") => add(&mut s.waf_proto),
                    Some("adaptive_rate_limit" | "rate") => add(&mut s.waf_rate),
                    Some("script_probe_flood" | "not_found_probe_flood" | "probe") => {
                        add(&mut s.waf_probe)
                    }
                    Some("login_brute_force") => add(&mut s.waf_login),
                    _ => {}
                }
            }
            "haldir_response_dlp_blocks_total" => add(&mut s.response_dlp_blocks),
            "haldir_internal_api_decoys_total" => add(&mut s.internal_api_decoys),
            "haldir_decoy_service_events_total" => {
                add(&mut s.decoy_service_events);
                match extract_label(labels, "service") {
                    Some("redis") => add(&mut s.decoy_redis),
                    Some("mysql") => add(&mut s.decoy_mysql),
                    Some("elasticsearch" | "elastic") => add(&mut s.decoy_elastic),
                    Some("postgres" | "postgresql") => add(&mut s.decoy_postgres),
                    _ => {}
                }
            }
            "haldir_http3_requests_total" => add(&mut s.http3_requests),
            "haldir_websocket_upgrades_total" => add(&mut s.websocket_upgrades),
            "haldir_llm_calls_total" => match extract_label(labels, "surface") {
                Some("http") => add(&mut s.llm_calls_http),
                Some("ssh") => add(&mut s.llm_calls_ssh),
                _ => {}
            },
            "haldir_xdp_packets_total" => {
                match (extract_label(labels, "action"), extract_label(labels, "ip_version")) {
                    (Some("pass"), Some("v4")) => add(&mut s.xdp_pass_v4),
                    (Some("drop"), Some("v4")) => add(&mut s.xdp_drop_v4),
                    (Some("tarpit_pass"), Some("v4")) => add(&mut s.xdp_tarpit_pass_v4),
                    (Some("pass"), Some("v6")) => add(&mut s.xdp_pass_v6),
                    (Some("drop"), Some("v6")) => add(&mut s.xdp_drop_v6),
                    (Some("tarpit_pass"), Some("v6")) => add(&mut s.xdp_tarpit_pass_v6),
                    _ => {}
                }
            }
            "haldir_exploit_traps_total" => {
                add(&mut s.exploit_traps);
                if let Some(kind) = extract_label(labels, "kind")
                    && !kind.is_empty()
                {
                    let slot = exploit_kinds.entry(kind.to_owned()).or_insert(0);
                    *slot = slot.saturating_add(n);
                }
            }
            "haldir_ingest_canary_trips_total" => add(&mut s.ingest_canary_trips),
            "haldir_ingest_auth_failed_total" => add(&mut s.ingest_auth_failed),
            "haldir_persist_dropped_total" => add(&mut s.persist_dropped),
            "haldir_ssh_tarpit_sessions_total" => add(&mut s.ssh_tarpit_sessions),
            "haldir_ssh_lateral_movement_total" => add(&mut s.ssh_lateral_movement),
            "haldir_ssh_tarpit_shed_total" => add(&mut s.ssh_tarpit_shed),
            "haldir_ssh_connections_shed_total" => add(&mut s.ssh_connections_shed),
            "haldir_ssh_sessions_shed_total" => add(&mut s.ssh_sessions_shed),
            "haldir_ssh_proxy_v2_rejected_total" => add(&mut s.ssh_proxy_v2_rejected),
            "haldir_ssh_sanitizer_blocked_total" => add(&mut s.ssh_sanitizer_blocked),
            "haldir_http_connections_shed_total" => add(&mut s.http_connections_shed),
            "haldir_proxy_v2_rejected_total" => add(&mut s.proxy_v2_rejected),
            "haldir_http_tls_handshake_errors_total" => add(&mut s.tls_handshake_errors),
            "haldir_tetragon_events_total" => add(&mut s.tetragon_events),
            "haldir_tetragon_trips_total" => add(&mut s.tetragon_trips),
            "haldir_tetragon_reconnects_total" => add(&mut s.tetragon_reconnects),
            "haldir_enforcer_deliveries_total" => {
                let status = extract_label(labels, "status").unwrap_or("");
                let enforcer = extract_label(labels, "enforcer").unwrap_or("");
                if status == "ok" {
                    add(&mut s.enforcer_ok);
                    if enforcer.contains("xdp") || enforcer.contains("ebpf") {
                        add(&mut s.enforcer_xdp_ok);
                    } else if enforcer.contains("cloudflare") {
                        add(&mut s.enforcer_cloudflare_ok);
                    } else if enforcer.contains("crowdsec") {
                        add(&mut s.enforcer_crowdsec_ok);
                    } else if enforcer.contains("alert") || enforcer.contains("webhook") {
                        add(&mut s.enforcer_alert_ok);
                    } else if enforcer.contains("peer") {
                        add(&mut s.enforcer_peer_ok);
                    }
                } else {
                    add(&mut s.enforcer_err);
                }
            }
            "haldir_peer_sync_received_total" => {
                if extract_label(labels, "status") == Some("applied") {
                    add(&mut s.peer_sync_applied);
                }
            }
            "haldir_peer_sync_pq_verified_total" => add(&mut s.peer_pq_verified),
            "haldir_peer_anti_entropy_synced_total" => add(&mut s.peer_anti_entropy_synced),
            "haldir_peer_self_heal_requeued_total" => add(&mut s.peer_self_heal_requeued),
            "haldir_peer_sync_revoked_rejected_total" => add(&mut s.peer_revoked_rejected),
            "haldir_peer_unban_received_total" => add(&mut s.peer_unban_received),
            "haldir_outbox_dead_letter_total" => add(&mut s.outbox_dead_letter_metric),
            "haldir_landlock_enforced" => s.landlock_enforced = Some(value),
            "haldir_sentinel_connected" => s.sentinel_connected = Some(value),
            "haldir_sentinel_events_sent_total" => add(&mut s.sentinel_events_sent),
            "haldir_sentinel_events_dropped_total" => add(&mut s.sentinel_events_dropped),
            "haldir_sentinel_verdicts_total" => add(&mut s.sentinel_verdicts),
            "haldir_sentinel_verdict_rejected_total" => add(&mut s.sentinel_verdict_rejected),
            _ => {}
        }
    }
    let mut kinds: Vec<(String, u64)> = exploit_kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    s.exploit_by_kind = kinds;
    s
}

fn parse_sample_line(line: &str) -> Option<(&str, &str, f64)> {
    let (name, labels, rest) = if let Some(open) = line.find('{') {
        let after = line.get(open.saturating_add(1)..)?;
        let close = find_closing_brace(after)?;
        let end = open.saturating_add(1).saturating_add(close);
        (
            line.get(..open)?.trim(),
            line.get(open.saturating_add(1)..end)?,
            line.get(end.saturating_add(1)..)?.trim_start(),
        )
    } else {
        let split = line.find(char::is_whitespace)?;
        (line.get(..split)?, "", line.get(split..)?.trim_start())
    };
    let value = rest.split_whitespace().next()?.parse::<f64>().ok()?;
    Some((name, labels, value))
}

fn find_closing_brace(input: &str) -> Option<usize> {
    let (mut in_quotes, mut escaped) = (false, false);
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
        } else if in_quotes && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && ch == '}' {
            return Some(idx);
        }
    }
    None
}

fn extract_label<'a>(labels: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=\"");
    let mut offset = 0usize;
    while let Some(rel) = labels.get(offset..)?.find(&prefix) {
        let idx = offset.saturating_add(rel);
        let boundary = idx == 0
            || labels.as_bytes().get(idx - 1).is_some_and(|b| matches!(b, b',' | b' ' | b'\t'));
        if boundary {
            let rest = labels.get(idx.saturating_add(prefix.len())..)?;
            return rest.get(..rest.find('"')?);
        }
        offset = idx.saturating_add(prefix.len());
    }
    None
}

fn f64_to_u64_sat(val: f64) -> u64 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= u64::MAX as f64 {
        u64::MAX
    } else {
        val.round() as u64
    }
}
