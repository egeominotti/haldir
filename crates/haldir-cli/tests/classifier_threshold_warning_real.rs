//! A `scanner_min_events` above `inter_arrival_window` can never be reached. The runtime lowers it
//! and says so where an operator looks: the log at start and on reload, and `haldir doctor`.

use std::fs;
use std::path::Path;

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions, init_tracing, run_doctor};
use haldir_core::{HaldirConfig, KeyRing};
use tempfile::TempDir;

fn secrets() -> LoadedSecrets {
    LoadedSecrets::from_parts(KeyRing::new(1, [0x43; 32], Vec::new()), [0x21; 32], None, None, None)
}

fn config(dir: &Path, classifier: &str) -> String {
    format!(
        "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         [ssh]\nenabled = false\n[storage]\nsqlite_path = \"{0}/haldir.db\"\n\
         [observability]\naudit_jsonl_path = \"{0}/audit.jsonl\"\n[classifier]\n{classifier}\n",
        dir.display()
    )
}

fn warnings(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("audit.jsonl"))
        .expect("audit log")
        .lines()
        .filter(|line| line.contains("\"WARN\"") && line.contains("scanner_min_events"))
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn unreachable_scanner_threshold_is_reported_at_start_on_reload_and_by_doctor() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let parse = |classifier: &str| HaldirConfig::from_toml(&config(dir.path(), classifier)).expect("config loads");
    let doctor = async |classifier: &str| {
        fs::write(&cfg_path, config(dir.path(), classifier)).expect("write config");
        let report = run_doctor(Some(&cfg_path)).await.expect("doctor");
        report.checks.into_iter().find(|c| c.name == "classifier").map(|c| (c.status, c.detail))
    };

    let too_high = parse("scanner_min_events = 17");
    init_tracing(&too_high.observability).expect("init tracing");
    let runtime = HaldirRuntime::start(
        too_high, secrets(), RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("an existing configuration must still start");
    let at_start = warnings(dir.path());
    assert_eq!(at_start.len(), 1, "one warning at start: {at_start:?}");
    assert!(at_start[0].contains("17") && at_start[0].contains("16"), "{at_start:?}");

    runtime.reload_config(parse("scanner_min_events = 16"), secrets()).await.expect("reload");
    assert_eq!(warnings(dir.path()).len(), 1, "a reachable threshold is not reported");
    runtime.reload_config(parse("inter_arrival_window = 4"), secrets()).await.expect("reload");
    assert_eq!(warnings(dir.path()).len(), 2, "the reload must report it again");
    runtime.shutdown().await.expect("stop");

    let (status, detail) = doctor("scanner_min_events = 17").await.expect("doctor reports the threshold");
    assert_eq!(status, "warn");
    assert!(detail.contains("scanner_min_events") && detail.contains("inter_arrival_window"), "{detail}");
    assert_eq!(doctor("scanner_min_events = 16").await, None);
}
