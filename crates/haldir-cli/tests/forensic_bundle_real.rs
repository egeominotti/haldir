use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_cli::report::bundle::{export_signed_bundle, verify_signed_bundle};
use haldir_cli::report::ReportOptions;
use haldir_cli::ReportFormatArg;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig,
};
use haldir_storage::SqliteStore;
use tempfile::tempdir;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[test]
fn signed_forensic_bundle_verifies_pq_signature_and_rejects_any_tampering() {
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let _ = haldir_cli::run_init(&cfg_path, dir.path(), true).expect("init");
    let raw = std::fs::read_to_string(&cfg_path).expect("read toml");
    let cfg = HaldirConfig::from_toml(&raw).expect("parse toml");
    let db_path = dir.path().join(&cfg.storage.sqlite_path);

    let store = SqliteStore::open(&db_path).expect("open");
    let ts = now_ms();
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 3600 },
        None, 1, ts, 3600,
    );
    let trip = CanaryTripRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(ip),
        canary_id: CanaryId([0x33; 8]),
        kind: CanaryKind::AwsAccessKey,
        token_hash: [0x99; 32],
        source: "http".to_owned(),
        action: cmd.action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(ip),
        actor_class: ActorClass::AiAgent,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(CanaryId([0x33; 8])),
        canary_kind: Some(CanaryKind::AwsAccessKey),
        action: Some(cmd.action.clone()),
        decision: "revoke_and_block".to_owned(),
        shadow_mode: false,
        reason: "exploit_trap:oast_callback_probe".to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("record");
    let _ = store.close();

    let bundle_dir = dir.path().join("evidence-bundle");
    let opts = ReportOptions {
        config_path: Some(cfg_path),
        sqlite_path: Some(db_path),
        actor_filter: None,
        format: ReportFormatArg::Markdown,
        since_hours: 0,
        limit: 5_000,
        output: None,
    };
    let summary = export_signed_bundle(&opts, &bundle_dir).expect("export bundle");
    assert_eq!(summary.event_count, 1);
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("manifest.sig").is_file());
    assert!(bundle_dir.join("manifest.pub").is_file());
    assert!(bundle_dir.join("ledger.json").is_file());
    assert!(bundle_dir.join("stix-bundle.json").is_file());

    let verified = verify_signed_bundle(&bundle_dir).expect("valid bundle must verify");
    assert_eq!(verified.event_count, 1);
    assert_eq!(verified.chain_tip_hex, summary.chain_tip_hex);

    // Tamper 1 byte in events.json -> MUST fail verification
    let events_path = bundle_dir.join("events.json");
    let orig = std::fs::read_to_string(&events_path).expect("read events");
    std::fs::write(&events_path, orig.replace("oast_callback_probe", "oast_callback_probX")).expect("tamper");
    assert!(verify_signed_bundle(&bundle_dir).is_err(), "tampered events.json must fail closed");
    std::fs::write(&events_path, orig).expect("restore");

    // Unexpected unverified extra file in bundle directory -> MUST fail closed
    let extra = bundle_dir.join("injected.txt");
    std::fs::write(&extra, b"unverified").expect("write extra");
    assert!(verify_signed_bundle(&bundle_dir).is_err(), "unexpected extra file must fail closed");
    std::fs::remove_file(&extra).expect("rm extra");

    // Out-of-band pinned pubkey succeeds for matching key and rejects mismatched key
    let pinned_ok = bundle_dir.join("manifest.pub");
    assert!(
        haldir_cli::report::bundle::verify_signed_bundle_with_pubkey(&bundle_dir, Some(&pinned_ok)).is_ok()
    );
    let wrong_pk = dir.path().join("wrong.pub");
    std::fs::write(&wrong_pk, vec![0xAAu8; 1952]).expect("write wrong pk");
    assert!(
        haldir_cli::report::bundle::verify_signed_bundle_with_pubkey(&bundle_dir, Some(&wrong_pk)).is_err(),
        "mismatched pinned pubkey must fail closed"
    );

    // Tamper 1 byte in manifest.sig -> MUST fail ML-DSA-65 verification
    let sig_path = bundle_dir.join("manifest.sig");
    let mut sig = std::fs::read(&sig_path).expect("read sig");
    sig[0] ^= 0x01;
    std::fs::write(&sig_path, &sig).expect("tamper sig");
    assert!(verify_signed_bundle(&bundle_dir).is_err(), "tampered ML-DSA-65 signature must fail closed");
}
