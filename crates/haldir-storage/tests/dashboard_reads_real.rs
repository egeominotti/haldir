//! What `haldir top` relies on: opening somebody else's database without altering it, and trip
//! counts that separate canary hits from surfaces that already have their own metric.

use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_SEMANTIC_SCOPE, EnforcementAction, KeyRing, RegisteredCanary,
};
use haldir_storage::{SCHEMA_VERSION, SqliteStore, StorageError};
use rusqlite::Connection;
use tempfile::TempDir;

fn record(store: &SqliteStore, kind: CanaryKind, source: &str) {
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    let action = EnforcementAction::AuditOnly { reason: source.to_owned() };
    let trip = CanaryTripRecord {
        timestamp_ms: 1_000,
        actor: actor.clone(),
        canary_id: CanaryId([1; 8]),
        kind,
        token_hash: [2; 32],
        source: source.to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: 1_000,
        actor,
        actor_class: ActorClass::Unknown,
        containment: ContainmentState::Monitored,
        offense_count: 1,
        canary_id: Some(CanaryId([1; 8])),
        canary_kind: Some(kind),
        action: Some(action),
        decision: "audit_only".to_owned(),
        shadow_mode: false,
        reason: source.to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, &[], &audit).expect("record trip");
}

#[test]
fn trips_with_their_own_metric_are_separated_from_canary_hits() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    record(&store, CanaryKind::SemanticNonce, "query");
    record(&store, CanaryKind::SemanticNonce, "path");
    record(&store, CanaryKind::Route, "path");
    record(&store, CanaryKind::BearerToken, "authorization_bearer");
    record(&store, CanaryKind::ApiKey, "ssh_command");
    for metered in [
        "zero_rule_waf:syntactic_sqli",
        "response_dlp:passwd",
        "sse:read_secrets",
        "tetragon",
        "edge_sentinel:bot",
        "my-own-waf",
        "operator_ban_cidr",
    ] {
        record(&store, CanaryKind::SemanticNonce, metered);
    }
    let counts = store.count_rows().expect("counts");
    assert_eq!(counts.canary_trips, 12);
    assert_eq!(counts.canary_trips_metered, 7);
    assert_eq!(counts.canary_trips_html, 2);
    store.close().expect("close");
}

#[test]
fn every_label_of_the_real_scanner_counts_as_a_canary_hit() {
    let fixed = |id: u8, kind, token: &str| RegisteredCanary {
        id: CanaryId([id; 8]),
        kind,
        token: token.to_owned(),
        secret: None,
        scope: "global".to_owned(),
        revoked: false,
        created_at_ms: 0,
    };
    let engine = CanaryEngine::new(
        KeyRing::new(1, [7; 32], Vec::new()),
        vec![
            fixed(1, CanaryKind::Route, "/backup/dump.sql"),
            fixed(2, CanaryKind::AwsAccessKey, "AKIAIOSFODNN7EXAMPLE"),
            fixed(3, CanaryKind::SshPubKey, "SHA256:abc"),
            fixed(4, CanaryKind::ApiKey, "build-key"),
        ],
    );
    let mint = |kind, scope| engine.mint_stateless(kind, CanaryId([9; 8]), scope);
    let html = mint(CanaryKind::SemanticNonce, DEFAULT_HTTP_SEMANTIC_SCOPE);
    let bearer = mint(CanaryKind::BearerToken, DEFAULT_HTTP_BEARER_SCOPE);
    let key = mint(CanaryKind::ApiKey, DEFAULT_HTTP_API_KEY_SCOPE);
    let sigv4 = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261220/us-east-1/s3/aws4_request";
    let scan = |path: &str, query: Option<&str>, header: (&str, &str)| {
        engine.scan_http_headers_and_uri_iter(path, query, [header]).expect("scanner match")
    };
    let none = ("accept", "*/*");
    let mut hits = vec![
        scan("/backup/dump.sql", None, none),
        scan("/", Some(&format!("ref={html}")), none),
        scan("/", None, ("cookie", &format!("sid={bearer}"))),
        scan("/", None, ("authorization", &format!("Bearer {bearer}"))),
        scan("/", None, ("authorization", sigv4)),
        scan("/", None, ("x-api-key", &key)),
        // `deploy:build-key`, as curl and git send a name and a password.
        scan("/", None, ("authorization", "Basic ZGVwbG95OmJ1aWxkLWtleQ==")),
    ];
    for name in ["x-auth-token", "api-key", "x-access-token", "private-token", "x-vault-token"] { hits.push(scan("/", None, (name, &key))); }
    hits.push(engine.match_ssh_pubkey("SHA256:abc").expect("ssh key"));

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    for hit in &hits {
        record(&store, hit.kind, &hit.source);
    }
    let counts = store.count_rows().expect("counts");
    assert_eq!(counts.canary_trips, 13);
    assert_eq!(counts.canary_trips_metered, 0, "a scanner label is unknown: {hits:?}");
    assert_eq!(counts.canary_trips_html, 1);
    store.close().expect("close");
}

#[test]
fn opening_an_existing_database_never_creates_one() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("nested").join("haldir.db");
    assert!(SqliteStore::open_existing(&path).is_err());
    assert!(!path.exists() && !dir.path().join("nested").exists());

    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, b"").expect("empty file");
    assert!(SqliteStore::open_existing(&empty).is_err());
    assert_eq!(std::fs::metadata(&empty).expect("meta").len(), 0, "an unrelated file was changed");
}

#[test]
fn opening_an_older_database_reports_it_and_does_not_migrate_it() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    SqliteStore::open(&path).expect("open").close().expect("close");
    let conn = Connection::open(&path).expect("raw");
    conn.execute("DELETE FROM schema_migrations WHERE version = ?1", [i64::from(SCHEMA_VERSION)]).expect("downgrade");
    drop(conn);

    let err = SqliteStore::open_existing(&path).err().expect("older schema");
    assert!(matches!(err, StorageError::SchemaMismatch { found, expected } if found == SCHEMA_VERSION - 1 && expected == SCHEMA_VERSION), "{err}");
    let conn = Connection::open(&path).expect("raw");
    let version: i64 = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).expect("version");
    assert_eq!(version, i64::from(SCHEMA_VERSION - 1), "the dashboard migrated the daemon's database");
}

#[test]
fn an_existing_database_can_be_read_and_changed_while_another_process_has_it_open() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let daemon = SqliteStore::open(&path).expect("daemon");
    record(&daemon, CanaryKind::Route, "path");
    let top = SqliteStore::open_existing(&path).expect("top");
    assert_eq!(top.count_rows().expect("counts").canary_trips, 1);
    assert_eq!(top.requeue_dead_letter_outbox(1).expect("write"), 0);
    top.close().expect("close top");
    record(&daemon, CanaryKind::Route, "path");
    assert_eq!(daemon.count_rows().expect("counts").canary_trips, 2);
    daemon.close().expect("close daemon");
}
