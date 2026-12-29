use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{
    ActorKey, DeploymentMode, EnforcementAction, HaldirConfig, Observation,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use haldir_tetragon::pb::fine_guidance_sensors_server::{
    FineGuidanceSensors, FineGuidanceSensorsServer,
};
use haldir_tetragon::pb::{
    GetEventsRequest, GetEventsResponse, KprobeAction, KprobeArgument, KprobeFile, KprobeSock, Pod,
    Process, ProcessExec, ProcessKprobe, ProcessLsm, get_events_response, kprobe_argument,
};
use haldir_tetragon::{
    CorePipelineSink, GrpcBackoffConfig, GrpcStreamIngestor, JsonStreamIngestor,
    TetragonFilterConfig, map_json_event, map_json_event_with_forensics, map_proto_event,
    map_proto_event_with_forensics, process_observation,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

const NOW_MS: u64 = 1_700_000_000_000;

fn filter_cfg() -> TetragonFilterConfig {
    TetragonFilterConfig {
        canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
        sigkill_policies: vec!["haldir-canary-sigkill".to_owned()],
        detect_policies: Vec::new(),
    }
}

fn enforcing_policy() -> HaldirConfig {
    HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    }
}

fn open_temp_store() -> (tempfile::TempDir, SqliteStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
    (dir, store)
}

async fn wait_for_outbox_len(store: &SqliteStore, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = store
            .claim_pending_outbox_async(NOW_MS, 32)
            .await
            .expect("claim outbox");
        if rows.len() >= expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected} outbox rows (got {})",
            rows.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct MockFreeTetragonServer {
    events: Vec<GetEventsResponse>,
}

#[tonic::async_trait]
impl FineGuidanceSensors for MockFreeTetragonServer {
    type GetEventsStream =
        Pin<Box<dyn Stream<Item = Result<GetEventsResponse, Status>> + Send + 'static>>;

    async fn get_events(
        &self,
        _request: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetEventsStream>, Status> {
        let (tx, rx) = mpsc::channel(8);
        let events = self.events.clone();
        tokio::spawn(async move {
            for event in events {
                if tx.send(Ok(event)).await.is_err() {
                    break;
                }
            }
            // Keep stream open until client disconnects so reconnect does not duplicate events.
            tx.closed().await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[tokio::test]
async fn test_real_tetragon_json_file_sigkill_correlates_to_workload_isolation() {
    let (dir, store) = open_temp_store();
    let log_path = dir.path().join("tetragon.jsonl");
    tokio::fs::write(&log_path, b"").await.expect("create log");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let policy = enforcing_policy();
    let sink = CorePipelineSink::with_clock(
        policy,
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let tail_path = log_path.clone();
    let tail_cfg = filter_cfg();
    let handle = tokio::spawn(async move {
        JsonStreamIngestor::tail_file(tail_path, &tail_cfg, &sink, shutdown_rx).await
    });

    // Append a benign process_exec first, followed by an authentic canary file Sigkill event.
    let benign = r#"{"process_exec":{"process":{"exec_id":"node1:1","pid":100,"binary":"/usr/bin/ls","pod":{"namespace":"prod","name":"payments-api-7f8b"}}},"node_name":"node-1","cluster_name":"prod-us"}"#;
    let canary = r#"{"process_kprobe":{"process":{"exec_id":"node1:2","pid":4242,"uid":0,"cwd":"/","binary":"/usr/bin/cat","arguments":"/etc/haldir-canary/aws_creds","pod":{"namespace":"prod","name":"payments-api-7f8b","container":{"id":"ctr-1","name":"api"}}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/aws_creds","flags":"O_RDONLY","permission":"-rw-------"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"node_name":"node-1","cluster_name":"prod-us","time":"2026-12-19T12:00:00Z"}"#;

    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .await
        .expect("open log for append");
    file.write_all(format!("{benign}\n").as_bytes())
        .await
        .expect("write benign");
    file.flush().await.expect("flush benign");

    // Write the canary line split across two writes to prove partial-line buffering works.
    let split_at = canary.len() / 2;
    file.write_all(&canary.as_bytes()[..split_at])
        .await
        .expect("write canary part 1");
    file.flush().await.expect("flush part 1");
    tokio::time::sleep(Duration::from_millis(80)).await;
    file.write_all(&canary.as_bytes()[split_at..])
        .await
        .expect("write canary part 2");
    file.write_all(b"\n").await.expect("write newline");
    file.flush().await.expect("flush part 2");

    wait_for_outbox_len(&store, 1).await;

    let _ = shutdown_tx.send(true);
    let stats = handle.await.expect("join tail task").expect("tail ok");
    assert_eq!(stats.events_seen, 2);
    assert_eq!(stats.observations_emitted, 1);
    assert_eq!(stats.parse_errors, 0);

    let rows = store
        .claim_pending_outbox_async(NOW_MS, 10)
        .await
        .expect("claim outbox");
    assert_eq!(rows.len(), 1);
    assert!(
        rows.iter()
            .all(|row| !matches!(row.action, EnforcementAction::DropIp { .. })),
        "file Sigkill must NEVER emit DropIp"
    );
    assert!(matches!(
        &rows[0].action,
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            pod_ip: None,
        } if cluster == "prod-us" && namespace == "prod" && pod == "payments-api-7f8b"
    ));

    let workload = ActorKey::Workload {
        cluster: "prod-us".to_owned(),
        namespace: "prod".to_owned(),
        pod: "payments-api-7f8b".to_owned(),
        pod_ip: None,
    };
    assert_eq!(ban_table.check(&workload, None, NOW_MS), BanVerdict::Drop);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_an_outgoing_connection_that_was_killed_is_recorded_and_bans_nobody() {
    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let policy = enforcing_policy();
    let cfg = TetragonFilterConfig {
        canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
        sigkill_policies: vec!["haldir-c2-egress".to_owned()],
        detect_policies: Vec::new(),
    };

    let line = r#"{"process_kprobe":{"process":{"exec_id":"node1:9","pid":512,"binary":"/usr/bin/curl","pod":{"namespace":"prod","name":"worker-9a"}},"function_name":"tcp_connect","args":[{"sock_arg":{"family":"AF_INET","type":"SOCK_STREAM","protocol":"IPPROTO_TCP","saddr":"10.244.0.12","daddr":"198.51.100.77","sport":52314,"dport":443}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-c2-egress"},"node_name":"node-1","cluster_name":"prod-us"}"#;

    let obs = map_json_event(line, &cfg)
        .expect("map json")
        .expect("expected observation");
    let expected_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    assert!(matches!(
        &obs,
        Observation::KernelPolicyReported {
            workload: ActorKey::Workload { cluster, namespace, pod, pod_ip: None },
            rule,
        } if cluster == "prod-us"
            && namespace == "prod"
            && pod == "worker-9a"
            && rule == "haldir-c2-egress"
    ));
    let workload = ActorKey::Workload {
        cluster: "prod-us".to_owned(),
        namespace: "prod".to_owned(),
        pod: "worker-9a".to_owned(),
        pod_ip: None,
    };

    process_observation(obs, &policy, &ban_table, &store, NOW_MS)
        .await
        .expect("process observation");

    let rows = store
        .claim_pending_outbox_async(NOW_MS, 10)
        .await
        .expect("claim outbox");
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0].action, EnforcementAction::AuditOnly { .. }), "{:?}", rows[0].action);
    for actor in [ActorKey::Ip(expected_ip), workload] {
        assert_eq!(ban_table.check(&actor, None, NOW_MS), BanVerdict::Allow, "{actor:?}");
    }

    // The same for the other hooks of an outgoing connection, also if they name no peer.
    let killed = |hook: &str, args: &str| {
        let line = format!(
            r#"{{"process_kprobe":{{"function_name":"{hook}","args":[{args}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-c2-egress"}}}}"#
        );
        map_json_event(&line, &cfg).expect("map json").expect("observation")
    };
    let sock = r#"{"sock_arg":{"saddr":"10.244.0.12","daddr":"198.51.100.77"}}"#;
    for (hook, args) in [
        ("tcp_v4_connect", sock),
        ("tcp_v6_connect", ""),
        ("security_socket_connect", r#"{"sock_arg":{"saddr":"10.244.0.12","daddr":"0.0.0.0"}}"#),
        ("tcp_sendmsg", sock),
    ] {
        let obs = killed(hook, args);
        assert!(matches!(obs, Observation::KernelPolicyReported { .. }), "{hook}: {obs:?}");
    }
    // Who connects to a server is known.
    let accepted = killed("inet_csk_accept", sock);
    assert!(
        matches!(accepted, Observation::KernelCanaryTripped { remote_ip: Some(ip), .. } if ip == expected_ip),
        "{accepted:?}"
    );
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_real_tonic_grpc_tetragon_stream_e2e() {
    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let policy = enforcing_policy();
    let sink = CorePipelineSink::with_clock(
        policy,
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );

    let benign_event = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessExec(ProcessExec {
            process: Some(Process {
                exec_id: "node1:10".to_owned(),
                pid: Some(200),
                binary: "/usr/bin/true".to_owned(),
                pod: Some(Pod {
                    namespace: "prod".to_owned(),
                    name: "web-0".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            parent: None,
        })),
        node_name: "node-1".to_owned(),
        cluster_name: "prod-eu".to_owned(),
        ..GetEventsResponse::default()
    };

    let canary_event = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                exec_id: "node1:11".to_owned(),
                pid: Some(9090),
                binary: "/usr/bin/cat".to_owned(),
                pod: Some(Pod {
                    namespace: "payments".to_owned(),
                    name: "payments-api-7f8b".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            parent: None,
            function_name: "security_file_open".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/aws_creds".to_owned(),
                    flags: "O_RDONLY".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            policy_name: "haldir-canary-sigkill".to_owned(),
            ..ProcessKprobe::default()
        })),
        node_name: "node-1".to_owned(),
        cluster_name: "prod-eu".to_owned(),
        ..GetEventsResponse::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let (server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);

    let service = MockFreeTetragonServer {
        events: vec![benign_event, canary_event],
    };
    let server_task = tokio::spawn(async move {
        Server::builder()
            .add_service(FineGuidanceSensorsServer::new(service))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = server_shutdown_rx.changed().await;
            })
            .await
    });

    let (client_shutdown_tx, client_shutdown_rx) = watch::channel(false);
    let endpoint = format!("http://{addr}");
    let client_task = tokio::spawn(async move {
        GrpcStreamIngestor::connect_and_stream_with_backoff(
            endpoint,
            filter_cfg(),
            sink,
            GrpcBackoffConfig {
                initial_backoff: Duration::from_millis(25),
                max_backoff: Duration::from_millis(100),
            },
            client_shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;

    let _ = client_shutdown_tx.send(true);
    let _ = server_shutdown_tx.send(true);

    let stats = client_task.await.expect("join client").expect("grpc ok");
    let _ = server_task.await.expect("join server");

    assert_eq!(stats.events_seen, 2);
    assert_eq!(stats.observations_emitted, 1);
    assert_eq!(stats.parse_errors, 0);
    assert_eq!(stats.sink_errors, 0);

    let rows = store
        .claim_pending_outbox_async(NOW_MS, 10)
        .await
        .expect("claim outbox");
    assert_eq!(rows.len(), 1);
    assert!(matches!(
        &rows[0].action,
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            pod_ip: None,
        } if cluster == "prod-eu" && namespace == "payments" && pod == "payments-api-7f8b"
    ));

    let workload = ActorKey::Workload {
        cluster: "prod-eu".to_owned(),
        namespace: "payments".to_owned(),
        pod: "payments-api-7f8b".to_owned(),
        pod_ip: None,
    };
    assert_eq!(ban_table.check(&workload, None, NOW_MS), BanVerdict::Drop);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_mapper_zero_fp_and_async_reader_edge_cases() {
    let cfg = TetragonFilterConfig {
        canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
        sigkill_policies: vec!["haldir-canary-sigkill".to_owned(), "net-watch".to_owned()],
        detect_policies: Vec::new(),
    };

    // Unrelated file open and sibling prefix collision must return Ok(None).
    let unrelated = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/passwd"}}],"policy_name":"baseline"}}"#;
    let sibling = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary-other/secret"}}],"policy_name":"baseline"}}"#;
    assert_eq!(map_json_event(unrelated, &cfg).expect("unrelated"), None);
    assert_eq!(map_json_event(sibling, &cfg).expect("sibling"), None);

    // Monitor-only policy (KPROBE_ACTION_POST) on canary prefix still emits remote_ip: None.
    let monitor = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/token"}}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-canary-monitor"}}"#;
    assert!(matches!(
        map_json_event(monitor, &cfg).expect("monitor"),
        Some(Observation::KernelCanaryTripped {
            remote_ip: None,
            rule,
            ..
        }) if rule == "haldir-canary-monitor"
    ));

    // Local bind must never promote saddr to remote_ip; return sock_arg daddr is used for
    // inet_csk_accept; saddr is NEVER promoted even when daddr is empty/unspecified;
    // IPv4-mapped IPv6 daddr is canonicalized to IPv4.
    let bind_evt = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"security_socket_bind","args":[{"sock_arg":{"saddr":"10.0.0.5","daddr":"0.0.0.0"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"net-watch"}}"#;
    assert!(matches!(
        map_json_event(bind_evt, &cfg).expect("bind"),
        Some(Observation::KernelCanaryTripped { remote_ip: None, .. })
    ));

    let saddr_only_accept = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"inet_csk_accept","return":{"sock_arg":{"saddr":"10.0.0.5","daddr":"0.0.0.0"}},"action":"KPROBE_ACTION_SIGKILL","policy_name":"net-watch"}}"#;
    assert!(matches!(
        map_json_event(saddr_only_accept, &cfg).expect("saddr only"),
        Some(Observation::KernelCanaryTripped { remote_ip: None, .. })
    ));

    let accept_return_evt = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"inet_csk_accept","return":{"sock_arg":{"saddr":"10.0.0.5","daddr":"198.51.100.88"}},"return_action":"KPROBE_ACTION_OVERRIDE","policy_name":"net-watch"}}"#;
    assert!(matches!(
        map_json_event(accept_return_evt, &cfg).expect("accept return"),
        Some(Observation::KernelCanaryTripped {
            remote_ip: Some(ip),
            ..
        }) if ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
    ));

    // Proto return_action + return sock_arg parity check.
    let accept_proto = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                pod: Some(Pod {
                    namespace: "prod".to_owned(),
                    name: "app".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "inet_csk_accept".to_owned(),
            r#return: Some(KprobeArgument {
                arg: Some(kprobe_argument::Arg::SockArg(KprobeSock {
                    saddr: "10.0.0.5".to_owned(),
                    daddr: "198.51.100.88".to_owned(),
                    ..KprobeSock::default()
                })),
            }),
            return_action: KprobeAction::Override as i32,
            policy_name: "net-watch".to_owned(),
            ..ProcessKprobe::default()
        })),
        cluster_name: "prod-us".to_owned(),
        ..GetEventsResponse::default()
    };
    assert!(matches!(
        map_proto_event(&accept_proto, &cfg).expect("accept proto"),
        Some(Observation::KernelCanaryTripped {
            remote_ip: Some(ip),
            ..
        }) if ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
    ));

    // sigkill_policies match WITHOUT path_match and with non-enforcing action must be ignored.
    let non_enforcing_policy = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"tcp_connect","args":[{"sock_arg":{"saddr":"10.0.0.5","daddr":"198.51.100.77"}}],"action":"KPROBE_ACTION_POST","policy_name":"net-watch"}}"#;
    assert_eq!(
        map_json_event(non_enforcing_policy, &cfg).expect("post policy"),
        None
    );
    let non_enforcing_proto = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            function_name: "tcp_connect".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::SockArg(KprobeSock {
                    saddr: "10.0.0.5".to_owned(),
                    daddr: "198.51.100.77".to_owned(),
                    ..KprobeSock::default()
                })),
            }],
            action: KprobeAction::Nopost as i32,
            policy_name: "net-watch".to_owned(),
            ..ProcessKprobe::default()
        })),
        ..GetEventsResponse::default()
    };
    assert_eq!(
        map_proto_event(&non_enforcing_proto, &cfg).expect("nopost proto"),
        None
    );

    // A canary path match carrying a sock_arg MUST stay remote_ip: None (IsolateWorkload).
    let path_and_sock = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/aws_creds"}},{"sock_arg":{"saddr":"10.0.0.5","daddr":"198.51.100.77"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"}}"#;
    assert!(matches!(
        map_json_event(path_and_sock, &cfg).expect("path and sock"),
        Some(Observation::KernelCanaryTripped {
            remote_ip: None,
            ..
        })
    ));

    let v6_mapped = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"app"}},"function_name":"inet_csk_accept","args":[{"sock_arg":{"saddr":"10.0.0.5","daddr":"::ffff:198.51.100.77"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"net-watch"}}"#;
    assert!(matches!(
        map_json_event(v6_mapped, &cfg).expect("v6 mapped"),
        Some(Observation::KernelCanaryTripped {
            remote_ip: Some(ip),
            ..
        }) if ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
    ));

    // read_async_reader skips blank lines and counts corrupt JSON without aborting.
    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let payload = format!("\n{{bad-json\n{unrelated}\n{monitor}\n");
    let stats = JsonStreamIngestor::read_async_reader(payload.as_bytes(), &cfg, &sink)
        .await
        .expect("read async reader");
    assert_eq!(stats.events_seen, 3);
    assert_eq!(stats.parse_errors, 1);
    assert_eq!(stats.observations_emitted, 1);
    assert_eq!(stats.sink_errors, 0);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_grpc_reconnects_after_initial_stream_close() {
    struct FlakyServer {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        canary: GetEventsResponse,
    }

    #[tonic::async_trait]
    impl FineGuidanceSensors for FlakyServer {
        type GetEventsStream =
            Pin<Box<dyn Stream<Item = Result<GetEventsResponse, Status>> + Send + 'static>>;

        async fn get_events(
            &self,
            _request: Request<GetEventsRequest>,
        ) -> Result<Response<Self::GetEventsStream>, Status> {
            let attempt = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (tx, rx) = mpsc::channel(4);
            let canary = self.canary.clone();
            tokio::spawn(async move {
                if attempt > 0 {
                    let _ = tx.send(Ok(canary)).await;
                    tx.closed().await;
                }
            });
            Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
        }
    }

    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );

    let canary = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                pod: Some(Pod {
                    namespace: "prod".to_owned(),
                    name: "reconn-pod".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "security_file_open".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/reconn".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            policy_name: "haldir-canary-sigkill".to_owned(),
            ..ProcessKprobe::default()
        })),
        cluster_name: "prod-us".to_owned(),
        ..GetEventsResponse::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let (server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server = FlakyServer {
        calls: Arc::clone(&calls),
        canary,
    };
    let server_task = tokio::spawn(async move {
        Server::builder()
            .add_service(FineGuidanceSensorsServer::new(server))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = server_shutdown_rx.changed().await;
            })
            .await
    });

    let (client_shutdown_tx, client_shutdown_rx) = watch::channel(false);
    let client_task = tokio::spawn(async move {
        GrpcStreamIngestor::connect_and_stream_with_backoff(
            format!("http://{addr}"),
            filter_cfg(),
            sink,
            GrpcBackoffConfig {
                initial_backoff: Duration::from_millis(15),
                max_backoff: Duration::from_millis(60),
            },
            client_shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;
    let _ = client_shutdown_tx.send(true);
    let _ = server_shutdown_tx.send(true);

    let stats = client_task.await.expect("join client").expect("grpc ok");
    let _ = server_task.await.expect("join server");

    assert!(stats.reconnects >= 1);
    assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    assert_eq!(stats.observations_emitted, 1);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_grpc_immediate_eof_grows_exponential_backoff() {
    struct EofThenCanaryServer {
        timestamps: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
        canary: GetEventsResponse,
    }

    #[tonic::async_trait]
    impl FineGuidanceSensors for EofThenCanaryServer {
        type GetEventsStream =
            Pin<Box<dyn Stream<Item = Result<GetEventsResponse, Status>> + Send + 'static>>;

        async fn get_events(
            &self,
            _request: Request<GetEventsRequest>,
        ) -> Result<Response<Self::GetEventsStream>, Status> {
            let attempt = {
                let mut guard = self.timestamps.lock().expect("lock timestamps");
                let idx = guard.len();
                guard.push(tokio::time::Instant::now());
                idx
            };
            let (tx, rx) = mpsc::channel(4);
            let canary = self.canary.clone();
            tokio::spawn(async move {
                if attempt >= 3 {
                    let _ = tx.send(Ok(canary)).await;
                    tx.closed().await;
                }
            });
            Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
        }
    }

    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let canary = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                pod: Some(Pod {
                    namespace: "prod".to_owned(),
                    name: "backoff-pod".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "security_file_open".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/backoff".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            policy_name: "haldir-canary-sigkill".to_owned(),
            ..ProcessKprobe::default()
        })),
        cluster_name: "prod-us".to_owned(),
        ..GetEventsResponse::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let (server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
    let timestamps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server = EofThenCanaryServer {
        timestamps: Arc::clone(&timestamps),
        canary,
    };
    let server_task = tokio::spawn(async move {
        Server::builder()
            .add_service(FineGuidanceSensorsServer::new(server))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = server_shutdown_rx.changed().await;
            })
            .await
    });

    let (client_shutdown_tx, client_shutdown_rx) = watch::channel(false);
    let client_task = tokio::spawn(async move {
        GrpcStreamIngestor::connect_and_stream_with_backoff(
            format!("http://{addr}"),
            filter_cfg(),
            sink,
            GrpcBackoffConfig {
                initial_backoff: Duration::from_millis(30),
                max_backoff: Duration::from_millis(120),
            },
            client_shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;
    let _ = client_shutdown_tx.send(true);
    let _ = server_shutdown_tx.send(true);
    let stats = client_task.await.expect("join client").expect("grpc ok");
    let _ = server_task.await.expect("join server");

    let recorded = timestamps.lock().expect("lock timestamps").clone();
    assert!(recorded.len() >= 4, "expected >= 4 RPC attempts, got {}", recorded.len());
    let gap_0_1 = recorded[1].duration_since(recorded[0]);
    let gap_1_2 = recorded[2].duration_since(recorded[1]);
    let gap_2_3 = recorded[3].duration_since(recorded[2]);
    // Expected sleeps: 30ms, 60ms, 120ms (must not reset to 30ms on empty Ok(None) streams).
    assert!(gap_0_1 >= Duration::from_millis(25), "gap_0_1={gap_0_1:?}");
    assert!(gap_1_2 >= Duration::from_millis(50), "gap_1_2={gap_1_2:?}");
    assert!(gap_2_3 >= Duration::from_millis(100), "gap_2_3={gap_2_3:?}");
    assert_eq!(stats.reconnects, 3);
    assert_eq!(stats.observations_emitted, 1);
    store.close_async().await.expect("close sqlite");
}

#[cfg(unix)]
#[tokio::test]
async fn test_tail_file_handles_unix_rename_log_rotation() {
    let (dir, store) = open_temp_store();
    let log_path = dir.path().join("tetragon.jsonl");
    let rotated_path = dir.path().join("tetragon.jsonl.1");
    let event1 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-before-rotate"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/one"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;
    let event2 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-after-rotate"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/two"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;

    // Include a trailing unterminated fragment on the old file to verify rotation clears pending bytes.
    tokio::fs::write(&log_path, format!("{event1}\n{{\"partial\":"))
        .await
        .expect("write initial log");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tail_path = log_path.clone();
    let cfg = filter_cfg();
    let handle = tokio::spawn(async move {
        JsonStreamIngestor::tail_file_with_interval(
            tail_path,
            &cfg,
            &sink,
            Duration::from_millis(20),
            shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;

    // Rotate the log file by rename and create a new file at the original path.
    tokio::fs::rename(&log_path, &rotated_path)
        .await
        .expect("rename old log");
    tokio::fs::write(&log_path, format!("{event2}\n"))
        .await
        .expect("write rotated log");

    wait_for_outbox_len(&store, 2).await;

    let _ = shutdown_tx.send(true);
    let stats = handle.await.expect("join tail task").expect("tail ok");
    assert_eq!(stats.observations_emitted, 2);
    assert_eq!(stats.parse_errors, 0);

    let rows = store
        .claim_pending_outbox_async(NOW_MS, 10)
        .await
        .expect("claim outbox");
    assert_eq!(rows.len(), 2);
    let pods: Vec<&str> = rows
        .iter()
        .filter_map(|row| match &row.action {
            EnforcementAction::IsolateWorkload { pod, .. } => Some(pod.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(pods, vec!["pod-before-rotate", "pod-after-rotate"]);
    store.close_async().await.expect("close sqlite");
}

#[cfg(unix)]
#[tokio::test]
async fn test_real_tonic_grpc_unix_domain_socket_kprobe_and_lsm_e2e() {
    let (dir, store) = open_temp_store();
    let sock_path = dir.path().join("t.sock");
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );

    let kprobe_event = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: Some(Process {
                exec_id: "node1:101".to_owned(),
                pid: Some(4242),
                uid: Some(0),
                binary: "/usr/bin/cat".to_owned(),
                pod: Some(Pod {
                    namespace: "prod".to_owned(),
                    name: "uds-kprobe-pod".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "security_file_open".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/uds_kprobe".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            policy_name: "haldir-canary-sigkill".to_owned(),
            ..ProcessKprobe::default()
        })),
        node_name: "node-uds".to_owned(),
        cluster_name: "prod-uds".to_owned(),
        ..GetEventsResponse::default()
    };

    let lsm_event = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessLsm(ProcessLsm {
            process: Some(Process {
                exec_id: "node1:102".to_owned(),
                pid: Some(7777),
                uid: Some(1000),
                binary: "/usr/bin/python3".to_owned(),
                pod: Some(Pod {
                    namespace: "payments".to_owned(),
                    name: "uds-lsm-pod".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "file_open".to_owned(),
            policy_name: "haldir-canary-sigkill".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/uds_lsm".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            ..ProcessLsm::default()
        })),
        node_name: "node-uds".to_owned(),
        cluster_name: "prod-uds".to_owned(),
        ..GetEventsResponse::default()
    };

    let uds_listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix socket");
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(uds_listener);
    let (server_shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
    let service = MockFreeTetragonServer {
        events: vec![kprobe_event, lsm_event],
    };
    let server_task = tokio::spawn(async move {
        Server::builder()
            .add_service(FineGuidanceSensorsServer::new(service))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = server_shutdown_rx.changed().await;
            })
            .await
    });

    let (client_shutdown_tx, client_shutdown_rx) = watch::channel(false);
    let endpoint = format!("unix://{}", sock_path.display());
    let client_task = tokio::spawn(async move {
        GrpcStreamIngestor::connect_and_stream_with_backoff(
            endpoint,
            filter_cfg(),
            sink,
            GrpcBackoffConfig {
                initial_backoff: Duration::from_millis(20),
                max_backoff: Duration::from_millis(80),
            },
            client_shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 2).await;

    let _ = client_shutdown_tx.send(true);
    let _ = server_shutdown_tx.send(true);

    let stats = client_task.await.expect("join uds client").expect("uds grpc ok");
    let _ = server_task.await.expect("join uds server");

    assert_eq!(stats.events_seen, 2);
    assert_eq!(stats.observations_emitted, 2);
    assert_eq!(stats.parse_errors, 0);
    assert_eq!(stats.sink_errors, 0);

    let rows = store
        .claim_pending_outbox_async(NOW_MS, 10)
        .await
        .expect("claim outbox");
    assert_eq!(rows.len(), 2);

    let kprobe_workload = ActorKey::Workload {
        cluster: "prod-uds".to_owned(),
        namespace: "prod".to_owned(),
        pod: "uds-kprobe-pod".to_owned(),
        pod_ip: None,
    };
    let lsm_workload = ActorKey::Workload {
        cluster: "prod-uds".to_owned(),
        namespace: "payments".to_owned(),
        pod: "uds-lsm-pod".to_owned(),
        pod_ip: None,
    };
    assert_eq!(ban_table.check(&kprobe_workload, None, NOW_MS), BanVerdict::Drop);
    assert_eq!(ban_table.check(&lsm_workload, None, NOW_MS), BanVerdict::Drop);

    let audits = store.list_audit_events_async(10).await.expect("list audits");
    assert_eq!(audits.len(), 2);
    assert!(audits[0].reason.contains("binary=/usr/bin/cat"));
    assert!(audits[0].reason.contains("pid=4242"));
    assert!(audits[0].reason.contains("uid=0"));
    assert!(audits[1].reason.contains("binary=/usr/bin/python3"));
    assert!(audits[1].reason.contains("pid=7777"));
    assert!(audits[1].reason.contains("uid=1000"));

    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_real_tetragon_json_process_lsm_and_forensics() {
    let (_dir, store) = open_temp_store();
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let cfg = TetragonFilterConfig {
        canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
        sigkill_policies: vec![
            "haldir-canary-sigkill".to_owned(),
            "haldir-lsm-egress".to_owned(),
        ],
        detect_policies: Vec::new(),
    };

    let lsm_file = r#"{"process_lsm":{"process":{"exec_id":"node2:1","pid":8181,"uid":33,"binary":"/usr/sbin/nginx","pod":{"namespace":"edge","name":"ingress-0"}},"function_name":"file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/lsm_secret"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"node_name":"node-2","cluster_name":"prod-us"}"#;
    let lsm_net = r#"{"process_lsm":{"process":{"exec_id":"node2:2","pid":9292,"uid":0,"binary":"/usr/bin/curl","pod":{"namespace":"edge","name":"ingress-1"}},"function_name":"socket_connect","args":[{"sock_arg":{"saddr":"10.0.0.10","daddr":"203.0.113.88"}}],"action":"KPROBE_ACTION_OVERRIDE","policy_name":"haldir-lsm-egress"},"node_name":"node-2","cluster_name":"prod-us"}"#;

    let mapped = map_json_event_with_forensics(lsm_file, &cfg)
        .expect("map lsm json")
        .expect("expected lsm event");
    assert_eq!(mapped.forensics.binary.as_deref(), Some("/usr/sbin/nginx"));
    assert_eq!(mapped.forensics.pid, Some(8181));
    assert_eq!(mapped.forensics.uid, Some(33));

    let payload = format!("{lsm_file}\n{lsm_net}\n");
    let stats = JsonStreamIngestor::read_async_reader(payload.as_bytes(), &cfg, &sink)
        .await
        .expect("read lsm jsonl");
    assert_eq!(stats.events_seen, 2);
    assert_eq!(stats.observations_emitted, 2);
    assert_eq!(stats.parse_errors, 0);

    let lsm_workload = ActorKey::Workload {
        cluster: "prod-us".to_owned(),
        namespace: "edge".to_owned(),
        pod: "ingress-0".to_owned(),
        pod_ip: None,
    };
    let c2_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    assert_eq!(ban_table.check(&lsm_workload, None, NOW_MS), BanVerdict::Drop);
    assert_eq!(ban_table.check(&ActorKey::Ip(c2_ip), None, NOW_MS), BanVerdict::Allow);

    let audits = store.list_audit_events_async(10).await.expect("list audits");
    assert_eq!(audits.len(), 2);
    assert!(audits[0].reason.contains("binary=/usr/sbin/nginx pid=8181 uid=33"));
    assert!(audits[1].reason.contains("binary=/usr/bin/curl pid=9292 uid=0"));

    // Cross-platform protobuf ProcessLsm mapping parity check.
    let proto_lsm = GetEventsResponse {
        event: Some(get_events_response::Event::ProcessLsm(ProcessLsm {
            process: Some(Process {
                pid: Some(5555),
                uid: Some(0),
                binary: "/usr/bin/sh".to_owned(),
                pod: Some(Pod {
                    namespace: "edge".to_owned(),
                    name: "ingress-2".to_owned(),
                    ..Pod::default()
                }),
                ..Process::default()
            }),
            function_name: "file_open".to_owned(),
            policy_name: "haldir-canary-sigkill".to_owned(),
            args: vec![KprobeArgument {
                arg: Some(kprobe_argument::Arg::FileArg(KprobeFile {
                    path: "/etc/haldir-canary/lsm_proto".to_owned(),
                    ..KprobeFile::default()
                })),
            }],
            action: KprobeAction::Sigkill as i32,
            ..ProcessLsm::default()
        })),
        cluster_name: "prod-us".to_owned(),
        ..GetEventsResponse::default()
    };
    let mapped_proto = map_proto_event_with_forensics(&proto_lsm, &cfg)
        .expect("map proto lsm")
        .expect("expected proto lsm event");
    assert_eq!(mapped_proto.forensics.binary.as_deref(), Some("/usr/bin/sh"));
    assert_eq!(mapped_proto.forensics.pid, Some(5555));
    assert_eq!(mapped_proto.forensics.uid, Some(0));

    // Escaped JSON strings, numeric action code (SIGKILL = 5), and >4 args inline->heap spill.
    let escaped_and_many_args = r#"{"process_kprobe":{"process":{"pid":6060,"uid":1000,"binary":"\/usr\/bin\/cat","pod":{"namespace":"edge","name":"pod-\"quoted\""}},"function_name":"security_file_open","args":[{"string_arg":"arg0"},{"string_arg":"arg1"},{"string_arg":"arg2"},{"string_arg":"arg3"},{"file_arg":{"path":"\/etc\/haldir-canary\/escaped\"cred"}}],"action":5,"policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;
    let mapped_escaped = map_json_event_with_forensics(escaped_and_many_args, &cfg)
        .expect("map escaped json")
        .expect("expected escaped canary match");
    assert_eq!(mapped_escaped.forensics.binary.as_deref(), Some("/usr/bin/cat"));
    assert!(matches!(
        &mapped_escaped.observation,
        Observation::KernelCanaryTripped {
            workload: ActorKey::Workload { pod, .. },
            remote_ip: None,
            ..
        } if pod == "pod-\"quoted\""
    ));
    assert!(map_json_event_with_forensics("{bad-json", &cfg).is_err());

    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_tail_file_handles_copy_truncate_at_eof() {
    let (dir, store) = open_temp_store();
    let log_path = dir.path().join("trunc.jsonl");
    let event1 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-before-truncate-long-name-1234567890"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/before-truncate"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;
    let event2 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-after-trunc"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/after"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;

    tokio::fs::write(&log_path, format!("{event1}\n"))
        .await
        .expect("write initial");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tail_path = log_path.clone();
    let cfg = filter_cfg();
    let handle = tokio::spawn(async move {
        JsonStreamIngestor::tail_file_with_interval(
            tail_path,
            &cfg,
            &sink,
            Duration::from_millis(20),
            shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;

    // Copy-truncate in place to a smaller file size.
    tokio::fs::write(&log_path, format!("{event2}\n"))
        .await
        .expect("truncate and rewrite");

    wait_for_outbox_len(&store, 2).await;

    let _ = shutdown_tx.send(true);
    let stats = handle.await.expect("join tail").expect("tail ok");
    assert_eq!(stats.observations_emitted, 2);
    assert_eq!(stats.parse_errors, 0);
    store.close_async().await.expect("close sqlite");
}

#[test]
fn test_mapper_normalizes_dot_segments_and_double_slashes_in_canary_paths() {
    let cfg = filter_cfg();
    let cases_match = [
        "/etc/haldir-canary/../haldir-canary/secret.env",
        "/etc//haldir-canary/./key",
        "/etc/haldir-canary/sub/../../haldir-canary/./creds",
        "/../../etc//haldir-canary/aws_creds",
    ];
    for path in cases_match {
        let evt = format!(
            r#"{{"process_kprobe":{{"process":{{"pod":{{"namespace":"prod","name":"app"}}}},"function_name":"security_file_open","args":[{{"file_arg":{{"path":"{path}"}}}}],"action":"KPROBE_ACTION_POST","policy_name":"baseline"}},"cluster_name":"prod-us"}}"#
        );
        let mapped = map_json_event(&evt, &cfg).expect("parse json");
        assert!(
            matches!(
                mapped,
                Some(Observation::KernelCanaryTripped { remote_ip: None, .. })
            ),
            "expected lexical normalization to match canary path `{path}`, got {mapped:?}"
        );
    }

    let cases_no_match = [
        "/etc/haldir-canary/../passwd",
        "/etc//haldir-canary-other/./secret",
        "/etc/haldir-canary/../../var/log/syslog",
    ];
    for path in cases_no_match {
        let evt = format!(
            r#"{{"process_kprobe":{{"process":{{"pod":{{"namespace":"prod","name":"app"}}}},"function_name":"security_file_open","args":[{{"file_arg":{{"path":"{path}"}}}}],"action":"KPROBE_ACTION_POST","policy_name":"baseline"}},"cluster_name":"prod-us"}}"#
        );
        assert_eq!(
            map_json_event(&evt, &cfg).expect("parse json"),
            None,
            "path escaping or sibling to canary dir must not match: `{path}`"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_tail_file_drains_old_fd_on_rename_rotation_and_sink_serializes_clones() {
    use haldir_tetragon::ObservationSink;

    let (dir, store) = open_temp_store();
    let log_path = dir.path().join("tetragon.jsonl");
    let rotated_path = dir.path().join("tetragon.jsonl.1");
    let event1 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-1"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/one"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;
    let event_late = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-late-flush"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/late"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;
    let event2 = r#"{"process_kprobe":{"process":{"pod":{"namespace":"prod","name":"pod-2"}},"function_name":"security_file_open","args":[{"file_arg":{"path":"/etc/haldir-canary/two"}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"},"cluster_name":"prod-us"}"#;

    let mut old_writer = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .await
        .expect("open log");
    old_writer
        .write_all(format!("{event1}\n").as_bytes())
        .await
        .expect("write event1");
    old_writer.flush().await.expect("flush event1");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        enforcing_policy(),
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(|| NOW_MS),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tail_path = log_path.clone();
    let cfg = filter_cfg();
    let tail_sink = sink.clone();
    let handle = tokio::spawn(async move {
        JsonStreamIngestor::tail_file_with_interval(
            tail_path,
            &cfg,
            &tail_sink,
            Duration::from_millis(80),
            shutdown_rx,
        )
        .await
    });

    wait_for_outbox_len(&store, 1).await;

    // Rename old file, create new file immediately, THEN flush a final line to the already-renamed fd
    // before the next poll interval wakes up: tailer must drain old fd before switching.
    tokio::fs::rename(&log_path, &rotated_path)
        .await
        .expect("rename");
    tokio::fs::write(&log_path, format!("{event2}\n"))
        .await
        .expect("write new file");
    old_writer
        .write_all(format!("{event_late}\n").as_bytes())
        .await
        .expect("flush late line to rotated fd");
    old_writer.flush().await.expect("flush late");

    wait_for_outbox_len(&store, 3).await;

    let _ = shutdown_tx.send(true);
    let stats = handle.await.expect("join tail").expect("tail ok");
    assert_eq!(stats.observations_emitted, 3);
    assert_eq!(stats.parse_errors, 0);

    // Concurrent cloned CorePipelineSinks targeting the same workload serialize ActorState RMW.
    let mut serial_policy = enforcing_policy();
    serial_policy.classifier.block_ttl_secs = 1;
    serial_policy.classifier.max_ttl_secs = 1;
    let tick = Arc::new(std::sync::atomic::AtomicU64::new(NOW_MS));
    let clock_tick = Arc::clone(&tick);
    let serial_sink = CorePipelineSink::with_clock(
        serial_policy,
        Arc::clone(&ban_table),
        store.clone(),
        Arc::new(move || clock_tick.fetch_add(10_000, std::sync::atomic::Ordering::SeqCst)),
    );
    let workload = ActorKey::Workload {
        cluster: "prod-us".to_owned(),
        namespace: "prod".to_owned(),
        pod: "serialized-pod".to_owned(),
        pod_ip: None,
    };
    let mut tasks = Vec::new();
    for idx in 0..8 {
        let s = serial_sink.clone();
        let w = workload.clone();
        tasks.push(tokio::spawn(async move {
            s.handle(Observation::KernelCanaryTripped {
                workload: w,
                remote_ip: None,
                rule: format!("rule-{idx}"),
            })
            .await
        }));
    }
    for t in tasks {
        t.await.expect("join sink task").expect("sink ok");
    }
    let actor = store
        .get_actor_async(&workload)
        .await
        .expect("get actor")
        .expect("actor stored");
    assert_eq!(actor.offense_count, 8);
    store.close_async().await.expect("close sqlite");
}
