use std::sync::Arc;

use haldir_core::{
    ActorKey, ContainmentState, DeploymentMode, EnforcementAction, HaldirConfig, Observation,
    TetragonConfig,
};
use haldir_enforce::{BanTable, BanVerdict};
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
        Observation::KernelPolicyReported { ref rule, .. } if rule == "haldir-anti-rce"
    ));

    // Passive detect policy matching tcp_connect MUST NOT carry the peer IP (zero-FP detect soak).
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
        Observation::KernelPolicyReported { .. }
    ));

    // The killed process chose the peer, so an enforcing policy on tcp_connect must not ban it either.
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
        Observation::KernelPolicyReported { ref rule, .. } if rule == "haldir-anti-rce-enforce"
    ));
    assert_eq!(mapped_enforce.forensics.target.as_deref(), Some("198.51.100.99"));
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

const NOW_MS: u64 = 1_700_000_000_000;

struct Rig {
    _dir: TempDir,
    store: SqliteStore,
    bans: Arc<BanTable>,
    sink: CorePipelineSink,
}

/// The whole pipeline with the default `[tetragon]` lists, enforcing.
fn rig() -> Rig {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("detect.db")).expect("sqlite");
    let policy = HaldirConfig { shadow_mode: false, ..HaldirConfig::default() };
    let bans = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(policy, Arc::clone(&bans), store.clone(), Arc::new(|| NOW_MS));
    Rig { _dir: dir, store, bans, sink }
}

impl Rig {
    async fn feed(&self, line: &str) {
        let mapped = map_json_event_with_forensics(line, &TetragonFilterConfig::default())
            .expect("parse")
            .expect("matched");
        self.sink.handle_mapped(mapped).await.expect("handle");
    }

    async fn queued(&self) -> Vec<EnforcementAction> {
        let rows = self.store.claim_pending_outbox_async(NOW_MS, 100).await.expect("outbox");
        rows.into_iter().map(|row| row.action).collect()
    }

    async fn is_isolated(&self, workload: &ActorKey) -> bool {
        let stored = self.store.get_actor_async(workload).await.expect("actor").expect("stored");
        let banned = self.bans.check(workload, None, NOW_MS) != BanVerdict::Allow;
        assert_eq!(stored.containment == ContainmentState::Blocked, banned, "{stored:?}");
        banned
    }
}

fn workload(namespace: &str, pod: &str) -> ActorKey {
    ActorKey::Workload {
        cluster: "unknown".to_owned(),
        namespace: namespace.to_owned(),
        pod: pod.to_owned(),
        pod_ip: None,
    }
}

fn file_open(path: &str, policy: &str) -> String {
    format!(
        r#"{{"node_name":"web-01","process_kprobe":{{"process":{{"binary":"/usr/bin/cat","pid":7,"uid":0}},"function_name":"security_file_open","args":[{{"file_arg":{{"path":"{path}"}}}}],"action":"KPROBE_ACTION_POST","policy_name":"{policy}"}}}}"#
    )
}

/// sudo, sshd and cron read `/etc/shadow`, and PHP `mail()` runs a shell: a policy that only
/// detects reports them and leaves the host and the pod alone.
#[tokio::test]
async fn detect_policies_report_but_never_isolate() {
    let rig = rig();
    rig.feed(&file_open("/etc/shadow", "haldir-kernel-deception")).await;
    let mail = |pod: &str| {
        format!(
            r#"{{"node_name":"web-01","process_kprobe":{{"process":{{"binary":"/usr/sbin/php-fpm8.4","pid":9,"uid":33,"pod":{{"namespace":"shop","name":"{pod}"}}}},"function_name":"security_bprm_check","args":[{{"linux_binprm_arg":{{"path":"/usr/bin/dash"}}}}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}}}"#
        )
    };
    rig.feed(&mail("php-0")).await;
    rig.feed(&mail("php-1")).await;

    let actions = rig.queued().await;
    let reasons: Vec<&str> = actions
        .iter()
        .map(|action| match action {
            EnforcementAction::AuditOnly { reason } => reason.as_str(),
            other => panic!("a detect-only policy enforced {other:?}"),
        })
        .collect();
    // The reason is all a webhook or alert shows, so it has to name the policy and the workload.
    assert_eq!(
        reasons,
        [
            "kernel_policy_detected:haldir-kernel-deception unknown/host/web-01",
            "kernel_policy_detected:haldir-anti-rce unknown/shop/php-0",
            "kernel_policy_detected:haldir-anti-rce unknown/shop/php-1",
        ]
    );
    for actor in [workload("host", "web-01"), workload("shop", "php-0"), workload("shop", "php-1")] {
        assert!(!rig.is_isolated(&actor).await, "{actor:?}");
    }
    let audits = rig.store.list_audit_events_async(10).await.expect("audits");
    assert_eq!(audits.len(), 3);
    assert!(audits.iter().all(|a| a.reason.starts_with("kernel_canary_tripped (") && !a.shadow_mode));
}

#[tokio::test]
async fn enforcing_policies_and_planted_files_still_isolate() {
    let kill = file_open("/etc/shadow", "haldir-anti-rce-enforce").replace("_POST", "_SIGKILL");
    // The bundled pack reports both decoy directories; a legitimate process has no reason to
    // open anything in them.
    let read = |path: &str| file_open(path, "haldir-kernel-deception");
    for line in [kill, read("/etc/haldir-canary/x"), read("/srv/haldir-canary/x")] {
        let rig = rig();
        rig.feed(&line).await;
        assert!(rig.is_isolated(&workload("host", "web-01")).await, "{line}");
        assert!(matches!(rig.queued().await[..], [EnforcementAction::IsolateWorkload { .. }]), "{line}");
    }
}

/// Reports and trips of one process and policy must not be counted as repeats of each other: a
/// scan of watched files would otherwise hide the read of a planted one.
#[tokio::test]
async fn many_reports_do_not_hide_the_read_of_a_planted_file() {
    let rig = rig();
    for n in 0..40 {
        rig.feed(&file_open(&format!("/root/.ssh/{n}"), "haldir-kernel-deception")).await;
    }
    assert!(!rig.is_isolated(&workload("host", "web-01")).await);
    rig.feed(&file_open("/etc/haldir-canary/x", "haldir-kernel-deception")).await;
    assert!(rig.is_isolated(&workload("host", "web-01")).await);
}

#[tokio::test]
async fn a_killed_outgoing_connection_names_its_destination_in_the_audit_log() {
    let rig = rig();
    let line = r#"{"node_name":"web-01","process_kprobe":{"process":{"binary":"/usr/bin/python3","pid":9002,"uid":33},"function_name":"tcp_connect","args":[{"int_arg":3},{"sock_arg":{"saddr":"10.0.0.5","daddr":"198.51.100.99"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-anti-rce-enforce"}}"#;
    rig.feed(line).await;

    let audits = rig.store.list_audit_events_async(8).await.expect("audits");
    assert_eq!(audits.len(), 1);
    assert_ne!(audits[0].containment, ContainmentState::Blocked);
    for part in ["haldir-anti-rce-enforce", "tcp_connect", "target=198.51.100.99"] {
        assert!(audits[0].reason.contains(part), "{part}: {}", audits[0].reason);
    }
    let destination = ActorKey::Ip("198.51.100.99".parse().expect("ip"));
    assert_eq!(rig.bans.check(&destination, None, NOW_MS), BanVerdict::Allow);
    assert_eq!(rig.bans.check(&audits[0].actor, None, NOW_MS), BanVerdict::Allow);
}
