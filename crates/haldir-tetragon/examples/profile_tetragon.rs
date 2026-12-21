#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Zero-mock profiler for `haldir-tetragon` gRPC & JSONL event mappers under realistic
//! high-volume (>95% ignored kernel events) production workloads.

use std::hint::black_box;
use std::time::Instant;

use haldir_tetragon::{
    TetragonFilterConfig, map_json_event_with_forensics, map_proto_event_with_forensics, pb,
};
use serde::Serialize;

#[derive(Serialize)]
struct BenchRow {
    name: &'static str,
    iters: u64,
    total_ns: u64,
    ns_per_op: f64,
}

#[derive(Serialize)]
struct Output {
    results: Vec<BenchRow>,
}

fn parse_iters() -> u64 {
    let args: Vec<String> = std::env::args().collect();
    for i in 1..args.len() {
        if args.get(i).map(String::as_str) == Some("--iters")
            && let Some(v) = args.get(i + 1)
            && let Ok(n) = v.parse::<u64>()
        {
            return n.max(1);
        }
    }
    100_000
}

fn run_bench<F: FnMut()>(name: &'static str, iters: u64, mut f: F) -> BenchRow {
    let warmup = (iters / 20).clamp(1, 500);
    for _ in 0..warmup {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let total_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    BenchRow {
        name,
        iters,
        total_ns,
        ns_per_op: total_ns as f64 / iters as f64,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iters = parse_iters();
    let cfg = TetragonFilterConfig {
        canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
        sigkill_policies: vec![
            "sentinel-secret-files".to_owned(),
            "sentinel-webshell-drop".to_owned(),
        ],
        detect_policies: Vec::new(),
    };

    let ignored_kprobe = pb::GetEventsResponse {
        event: Some(pb::get_events_response::Event::ProcessKprobe(pb::ProcessKprobe {
            process: Some(pb::Process {
                binary: "/usr/sbin/php-fpm8.4".to_owned(),
                pid: Some(12345),
                uid: Some(33),
                arguments: "--fpm-config /etc/php/8.4/fpm/php-fpm.conf".to_owned(),
                ..Default::default()
            }),
            function_name: "security_file_open".to_owned(),
            policy_name: "sentinel-exec-writable".to_owned(),
            action: pb::KprobeAction::Post as i32,
            args: vec![pb::KprobeArgument {
                arg: Some(pb::kprobe_argument::Arg::FileArg(pb::KprobeFile {
                    path: "/var/www/html/wordpress/wp-includes/version.php".to_owned(),
                    ..Default::default()
                })),
            }],
            ..Default::default()
        })),
        node_name: "dmluxury-new".to_owned(),
        cluster_name: "prod-eu-central".to_owned(),
        ..Default::default()
    };

    let ignored_json = r#"{"process_kprobe":{"process":{"exec_id":"abc","pid":12345,"uid":33,"binary":"/usr/sbin/php-fpm8.4","arguments":"--fpm-config /etc/php/8.4/fpm/php-fpm.conf"},"function_name":"security_file_open","policy_name":"sentinel-exec-writable","action":"KPROBE_ACTION_POST","args":[{"file_arg":{"path":"/var/www/html/wordpress/wp-includes/version.php"}}]},"node_name":"dmluxury-new","cluster_name":"prod-eu-central"}"#;

    let ignored_exec_json = r#"{"process_exec":{"process":{"exec_id":"def","pid":12346,"uid":33,"binary":"/usr/bin/cat","arguments":"/proc/loadavg"}},"node_name":"dmluxury-new","cluster_name":"prod-eu-central"}"#;

    let results = vec![
        run_bench("tetragon_proto_ignored_kprobe", iters, || {
            let r = map_proto_event_with_forensics(black_box(&ignored_kprobe), black_box(&cfg));
            let _ = black_box(r);
        }),
        run_bench("tetragon_json_ignored_kprobe", iters / 2, || {
            let r = map_json_event_with_forensics(black_box(ignored_json), black_box(&cfg));
            let _ = black_box(r);
        }),
        run_bench("tetragon_json_ignored_exec", iters / 2, || {
            let r = map_json_event_with_forensics(black_box(ignored_exec_json), black_box(&cfg));
            let _ = black_box(r);
        }),
    ];

    println!("{}", serde_json::to_string_pretty(&Output { results })?);
    Ok(())
}
