use std::fs::{self, OpenOptions};
use std::io::Write as _;

use haldir_cli::{WatchArgs, WatchFormatArg, run_watch_with_config};
use haldir_core::HaldirConfig;
use haldir_storage::SqliteStore;
use tempfile::tempdir;

#[tokio::test]
async fn watch_parses_caddy_json_and_nginx_combined_enforces_bans_and_respects_allowlist_and_xmlrpc() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("watch.db");
    let cfg_path = dir.path().join("haldir.toml");
    let caddy_log = dir.path().join("caddy.log");
    let nginx_log = dir.path().join("nginx.log");

    // Write Caddy JSON log (allowlisted /.env, attacker /.env, clean traffic, xmlrpc ObserveOnly flood)
    let mut caddy_lines = String::new();
    caddy_lines.push_str(
        r#"{"ts":1798856000.1,"status":200,"request":{"client_ip":"198.51.100.5","method":"GET","uri":"/.env","host":"shop.example","headers":{"User-Agent":["Mozilla/5.0"]}}}
"#,
    );
    caddy_lines.push_str(
        r#"{"ts":1798856000.2,"status":404,"request":{"client_ip":"203.0.113.10","method":"GET","uri":"/.env","host":"shop.example","headers":{"User-Agent":["curl/8.0"]}}}
"#,
    );
    caddy_lines.push_str(
        r#"{"ts":1798856000.3,"status":200,"request":{"client_ip":"198.51.101.20","method":"GET","uri":"/products","host":"shop.example","headers":{"User-Agent":["Mozilla/5.0"]}}}
"#,
    );
    for i in 0..30 {
        caddy_lines.push_str(&format!(
            r#"{{"ts":1798856001.{i},"status":200,"request":{{"client_ip":"198.51.101.30","method":"POST","uri":"/xmlrpc.php","host":"shop.example","headers":{{"User-Agent":["Jetpack/1.0"]}}}}}}
"#
        ));
    }
    fs::write(&caddy_log, caddy_lines).expect("write caddy");

    // Write Nginx Combined log (SQLi + wp-login brute-force)
    let mut nginx_lines = String::new();
    nginx_lines.push_str(
        "203.0.113.20 - - [02/Jan/2027:02:00:00 +0000] \"GET /items?id=1'%20UNION%20SELECT%201,2-- HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.8\"\n",
    );
    for _ in 0..6 {
        nginx_lines.push_str(
            "203.0.113.30 - - [02/Jan/2027:02:00:01 +0000] \"POST /wp-login.php HTTP/1.1\" 200 2048 \"-\" \"Mozilla/5.0\"\n",
        );
    }
    fs::write(&nginx_log, nginx_lines).expect("write nginx");

    let mut cfg = HaldirConfig {
        shadow_mode: false,
        allowlist_cidrs: vec!["198.51.100.0/24".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    cfg.http.exploit_traps = true;
    cfg.waf.enabled = true;
    cfg.waf.login_attempt_limit = 4;

    let args = WatchArgs {
        config: Some(cfg_path.clone()),
        logs: vec![caddy_log.clone(), nginx_log.clone()],
        format: WatchFormatArg::Auto,
        from_start: true,
        once: true,
        poll_ms: 50,
        json: false,
    };

    let summary = run_watch_with_config(&cfg_path, &cfg, &args).await.expect("run watch");
    assert_eq!(summary.allowlisted_skipped, 1);
    assert_eq!(summary.bans_enqueued, 3, "expected exactly 3 bans (.env, SQLi, wp-login), got {summary:?}");

    let store = SqliteStore::open(&db_path).expect("reopen db");
    let (bans, _) = store.load_active_enforcements_async(0, 100).await.expect("load bans");
    let banned_ips: Vec<String> = bans
        .iter()
        .filter_map(|c| match c.action {
            haldir_core::EnforcementAction::DropIp { ip, .. } => Some(ip.to_string()),
            _ => None,
        })
        .collect();
    assert!(banned_ips.contains(&"203.0.113.10".to_owned()), "expected .env attacker banned: {banned_ips:?}");
    assert!(banned_ips.contains(&"203.0.113.20".to_owned()), "expected SQLi attacker banned: {banned_ips:?}");
    assert!(banned_ips.contains(&"203.0.113.30".to_owned()), "expected wp-login brute-forcer banned: {banned_ips:?}");
    assert!(!banned_ips.contains(&"198.51.100.5".to_owned()), "allowlisted IP must NEVER be banned");
    assert!(!banned_ips.contains(&"198.51.101.30".to_owned()), "xmlrpc ObserveOnly must NEVER be banned");
    store.close().expect("close");

    // Verify shadow_mode records audit without banning on a newly rotated file
    let rotated = dir.path().join("caddy.log.1");
    fs::rename(&caddy_log, &rotated).expect("rename rotate");
    let mut fresh = OpenOptions::new().create(true).truncate(true).write(true).open(&caddy_log).expect("new log");
    writeln!(
        fresh,
        r#"{{"ts":1798856099.0,"status":404,"request":{{"client_ip":"203.0.113.99","method":"GET","uri":"/.git/config","host":"shop.example"}}}}"#
    ).expect("write rotated");
    drop(fresh);

    let mut shadow_cfg = cfg;
    shadow_cfg.shadow_mode = true;
    let shadow_args = WatchArgs {
        logs: vec![caddy_log],
        ..args
    };
    let shadow_summary = run_watch_with_config(&cfg_path, &shadow_cfg, &shadow_args).await.expect("shadow watch");
    assert_eq!(shadow_summary.shadow_audits, 1);
    assert_eq!(shadow_summary.bans_enqueued, 0);
}
