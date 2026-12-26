//! `haldir canary plant` writes a TracingPolicy named `haldir-planted-canaries` for any directory.

use haldir_tetragon::{TetragonFilterConfig, map_json_event_with_forensics};

#[test]
fn a_read_reported_by_the_planted_policy_is_mapped_in_any_directory() {
    let event = r#"{"node_name":"web-01","process_kprobe":{"process":{"binary":"/usr/bin/cat","pid":4242,"uid":33},"function_name":"security_file_open","args":[{"file_arg":{"path":"/srv/app/backup/.env.production.bak"}}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-planted-canaries"}}"#;
    let mapped = map_json_event_with_forensics(event, &TetragonFilterConfig::default())
        .expect("parse")
        .expect("the read of a planted decoy was dropped");
    assert!(format!("{:?}", mapped.observation).contains("haldir-planted-canaries"), "{:?}", mapped.observation);
    assert_eq!(mapped.forensics.binary.as_deref(), Some("/usr/bin/cat"));
}
