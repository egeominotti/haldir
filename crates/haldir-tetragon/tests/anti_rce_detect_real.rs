use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use haldir_core::{DeploymentMode, HaldirConfig, Observation, TetragonConfig};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use haldir_tetragon::pb::{
    GetEventsResponse, KprobeAction, KprobeArgument, KprobeSock, Process, ProcessKprobe,
    get_events_response, kprobe_argument,
};
use haldir_tetragon::{
    CorePipelineSink, ObservationSink, TetragonFilterConfig, map_json_event_with_forensics,
    map_proto_event_with_forensics,
};
use tempfile::TempDir;

#[test]
fn tetragon_config_includes_anti_rce_detect_and_enforce_defaults() {
    let cfg = TetragonConfig::default();
    assert!(cfg.detect_policies.iter().any(|p| p == "haldir-anti-rce"));
    assert!(cfg.detect_policies.iter().any(|p| p == "haldir-anti-privesc"));
    assert!(cfg.detect_policies.iter().any(|p| p == "haldir-kernel-deception"));
    assert!(cfg.sigkill_policies.iter().any(|p| p == "haldir-anti-rce-enforce"));
    assert!(cfg.sigkill_policies.iter().any(|p| p == "haldir-anti-privesc-enforce"));

    let filter = TetragonFilterConfig::from(&cfg);
    assert_eq!(filter.detect_policies, cfg.detect_policies);
    assert_eq!(filter.sigkill_policies, cfg.sigkill_policies);
}

#[test]
fn detect_policy_maps_non_sigkill_rce_events_safely_without_remote_ip_drop() {
    let filter = TetragonFilterConfig::default();

    // Non-Sigkill (POST) `haldir-anti-rce` event: php-fpm spawning /bin/sh.
    let rce_json = r#"{"node_name":"dmluxury-01","process_kprobe":{"process":{"binary":"/usr/sbin/php-fpm8.4","pid":4242,"uid":33},"function_name":"security_bprm_check","args":[{"string_arg":"/bin/sh"}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}"#;
    let mapped = map_json_event_with_forensics(rce_json, &filter)
        .expect("parse json")
        .expect("detect_policies must emit mapped event even on POST");
    assert_eq!(mapped.forensics.binary.as_deref(), Some("/usr/sbin/php-fpm8.4"));
    assert_eq!(mapped.forensics.pid, Some(4242));
    assert_eq!(mapped.forensics.uid, Some(33));
    assert!(matches!(
        mapped.observation,
        Observation::KernelCanaryTripped {
            remote_ip: None,
            ref rule,
            ..
        } if rule == "haldir-anti-rce"
    ));

    // Passive detect policy matching tcp_connect MUST keep remote_ip: None (zero-FP detect soak).
    let detect_egress = GetEventsResponse {
        node_name: "dmluxury-01".to_owned(),
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                binary: "/usr/sbin/php-fpm8.4".to_owned(),
                pid: Some(4243),
                uid: Some(33),
                ..Process::default()
            }),
            function_name: "tcp_connect".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::SockArg(KprobeSock {
                    saddr: "10.0.0.5".to_owned(),
                    daddr: "198.51.100.99".to_owned(),
                    ..KprobeSock::default()
                })),
            }],
            action: KprobeAction::Post as i32,
            policy_name: "haldir-anti-rce".to_owned(),
            ..ProcessKprobe::default()
        })),
        ..GetEventsResponse::default()
    };
    let mapped_detect = map_proto_event_with_forensics(&detect_egress, &filter)
        .expect("parse proto")
        .expect("detect policy must match");
    assert!(matches!(
        mapped_detect.observation,
        Observation::KernelCanaryTripped { remote_ip: None, .. }
    ));

    // Enforcing Sigkill policy (`haldir-anti-rce-enforce`) on tcp_connect MUST extract remote_ip for DropIp.
    let enforce_egress = GetEventsResponse {
        node_name: "dmluxury-01".to_owned(),
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                binary: "/usr/sbin/php-fpm8.4".to_owned(),
                pid: Some(4244),
                uid: Some(33),
                ..Process::default()
            }),
            function_name: "tcp_connect".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::SockArg(KprobeSock {
                    saddr: "10.0.0.5".to_owned(),
                    daddr: "198.51.100.99".to_owned(),
                    ..KprobeSock::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            policy_name: "haldir-anti-rce-enforce".to_owned(),
            ..ProcessKprobe::default()
        })),
        ..GetEventsResponse::default()
    };
    let mapped_enforce = map_proto_event_with_forensics(&enforce_egress, &filter)
        .expect("parse proto")
        .expect("enforce policy must match");
    assert!(matches!(
        mapped_enforce.observation,
        Observation::KernelCanaryTripped {
            remote_ip: Some(ip),
            ref rule,
            ..
        } if ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)) && rule == "haldir-anti-rce-enforce"
    ));
}

#[tokio::test]
async fn core_pipeline_persists_forensics_for_anti_rce_detect_policy() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("rce.db")).expect("sqlite");
    let mut policy = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    policy.tetragon.enabled = true;
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        policy,
        ban_table,
        store.clone(),
        Arc::new(|| 1_700_000_000_000),
    );

    let filter = TetragonFilterConfig::default();
    let rce_json = r#"{"node_name":"web-01","process_kprobe":{"process":{"binary":"/usr/sbin/php-fpm8.4","pid":9001,"uid":33},"function_name":"sys_memfd_create","args":[],"action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}"#;
    let mapped = map_json_event_with_forensics(rce_json, &filter)
        .expect("parse")
        .expect("matched");
    sink.handle_mapped(mapped).await.expect("sink handle");

    let audits = store.list_audit_events_async(10).await.expect("audits");
    assert_eq!(audits.len(), 1);
    assert!(audits[0].reason.contains("binary=/usr/sbin/php-fpm8.4"));
    assert!(audits[0].reason.contains("pid=9001"));
    assert!(audits[0].reason.contains("uid=33"));
}
