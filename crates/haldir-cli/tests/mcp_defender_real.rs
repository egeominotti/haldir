use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_cli::mcp_cmd::{McpServerOptions, run_mcp_stdio};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig,
};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tempfile::tempdir;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn setup_fixture() -> (tempfile::TempDir, std::path::PathBuf, HaldirConfig) {
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let _ = haldir_cli::run_init(&cfg_path, dir.path(), true).expect("init fixture");
    let raw_toml = std::fs::read_to_string(&cfg_path).expect("read init toml");
    let patched = raw_toml
        .replace("allowlist_cidrs = []", "allowlist_cidrs = [\"198.51.100.5/32\"]")
        .replace("exploit_traps = false", "exploit_traps = true")
        .replace("[waf]\nenabled = false", "[waf]\nenabled = true");
    std::fs::write(&cfg_path, &patched).expect("write patched toml");
    let parsed_cfg = HaldirConfig::from_toml(&patched).expect("valid patched toml");
    let db_path = if std::path::Path::new(&parsed_cfg.storage.sqlite_path).is_absolute() {
        std::path::PathBuf::from(&parsed_cfg.storage.sqlite_path)
    } else {
        dir.path().join(&parsed_cfg.storage.sqlite_path)
    };
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let ts = now_ms();
    let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: attacker, ttl_secs: 3600 },
        None,
        1,
        ts,
        3600,
    );
    let trip = CanaryTripRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(attacker),
        canary_id: CanaryId([0x42; 8]),
        kind: CanaryKind::Route,
        token_hash: [0x11; 32],
        source: "http".to_owned(),
        action: cmd.action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(attacker),
        actor_class: ActorClass::AiAgent,
        containment: ContainmentState::Blocked,
        offense_count: 2,
        canary_id: Some(CanaryId([0x42; 8])),
        canary_kind: Some(CanaryKind::Route),
        action: Some(cmd.action.clone()),
        decision: "block".to_owned(),
        shadow_mode: false,
        reason: "exploit_trap:log4shell_jndi".to_owned(),
    };
    store
        .record_trip_and_enqueue_atomic(&trip, &[cmd], &audit)
        .expect("record trip");
    let _ = store.close();
    (dir, cfg_path, parsed_cfg)
}

fn send_rpc_lines(opts: &McpServerOptions, lines: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for line in lines {
        input.push_str(&serde_json::to_string(line).expect("ser"));
        input.push('\n');
    }
    let mut out = Vec::new();
    run_mcp_stdio(Cursor::new(input.into_bytes()), &mut out, opts).expect("mcp stdio");
    let text = String::from_utf8(out).expect("utf8");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json-rpc response"))
        .collect()
}

#[test]
fn defender_mcp_readonly_lists_tools_queries_sqlite_and_blocks_writes() {
    let (_dir, cfg_path, _cfg) = setup_fixture();
    let opts = McpServerOptions {
        config_path: Some(cfg_path),
        allow_actions: false,
        max_ban_ttl_secs: 3600,
    };
    let responses = send_rpc_lines(
        &opts,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "haldir_list_bans", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "haldir_mitre_summary", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "haldir_export_stix", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "haldir_check_request", "arguments": {"method": "GET", "uri": "/.env"}}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "203.0.113.0/24", "ttl_secs": 300}}}),
        ],
    );
    assert_eq!(responses.len(), 7);
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "haldir-defender-mcp");

    let tools = responses[1]["result"]["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"haldir_status"));
    assert!(names.contains(&"haldir_export_stix"));
    assert!(!names.contains(&"haldir_ban_cidr"), "write tools hidden in read-only mode");

    let bans_text = responses[2]["result"]["content"][0]["text"].as_str().expect("bans text");
    assert!(bans_text.contains("203.0.113.88"));

    let mitre_text = responses[3]["result"]["content"][0]["text"].as_str().expect("mitre text");
    assert!(mitre_text.contains("T1190"));

    let stix_text = responses[4]["result"]["content"][0]["text"].as_str().expect("stix text");
    assert!(stix_text.contains("\"spec_version\": \"2.1\""));
    assert!(!stix_text.contains("198.51.100.5"));

    let check_text = responses[5]["result"]["content"][0]["text"].as_str().expect("check text");
    assert!(check_text.contains("secret_file_probe"), "unexpected check output: {check_text}");

    // Write attempt MUST fail closed with -32001 in read-only mode
    assert_eq!(responses[6]["error"]["code"].as_i64(), Some(-32001));
}

#[test]
fn defender_mcp_allow_actions_enforces_allowlist_ttl_and_reversible_ban_unban() {
    let (_dir, cfg_path, _cfg) = setup_fixture();
    let opts = McpServerOptions {
        config_path: Some(cfg_path),
        allow_actions: true,
        max_ban_ttl_secs: 3600,
    };
    let responses = send_rpc_lines(
        &opts,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "198.51.100.5/32", "ttl_secs": 300}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "203.0.113.0/24", "ttl_secs": 99999}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "203.0.113.0/24", "ttl_secs": 600}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "haldir_unban", "arguments": {"target": "203.0.113.0/24"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "0.0.0.0/0", "ttl_secs": 300}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "haldir_ban_cidr", "arguments": {"cidr": "127.0.0.1/32", "ttl_secs": 300}}}),
        ],
    );
    assert_eq!(responses[0]["error"]["code"].as_i64(), Some(-32002), "allowlisted CIDR must be rejected");
    assert_eq!(responses[1]["error"]["code"].as_i64(), Some(-32602), "TTL exceeding cap must be rejected");
    assert!(responses[2].get("result").is_some(), "valid CIDR ban must succeed");
    assert!(responses[3].get("result").is_some(), "reversible unban must succeed");
    assert_eq!(responses[4]["error"]["code"].as_i64(), Some(-32002), "0.0.0.0/0 must be rejected");
    assert_eq!(responses[5]["error"]["code"].as_i64(), Some(-32002), "loopback CIDR must be rejected");
}
