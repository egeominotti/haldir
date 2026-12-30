//! Shell behaviour that depends on the SSH session around the virtual filesystem: the overlay
//! stored between commands, the home directory of the user, and answers without an LLM.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, Company, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_ssh::{HaldirSshServer, SshDeps, SshServerConfig};
use haldir_storage::SqliteStore;
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Disconnect, Preferred, client, kex};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x7A; 32];

struct NoopClient;

impl client::Handler for NoopClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Runs each command in an exec channel of its own; returns stdout, stderr and exit status.
async fn run_as(user: &str, commands: &[&str]) -> Vec<(String, String, Option<u32>)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
    let mut policy = HaldirConfig::default();
    policy.ssh.listen_addr = "127.0.0.1:0".to_owned();
    policy.ssh.host_key_path = dir.path().join("host_key").to_string_lossy().into_owned();
    policy.ssh.reject_first_n_auth_attempts = 0;
    policy.ssh.accepted_credentials = vec![format!("{user}:pw")];
    let mut cfg = SshServerConfig::new(policy);
    cfg.auth_rejection_delay = Duration::from_millis(10);
    let deps = SshDeps {
        ban_table: Arc::new(BanTable::new(vec![])),
        canary_engine: Arc::new(CanaryEngine::new(
            KeyRing::new(1, [0x42u8; 32], vec![]),
            vec![],
        )),
        store: Some(store),
        llm: None,
        node_secret: NODE_SECRET,
    };
    let server = HaldirSshServer::bind(cfg, deps).expect("bind ssh");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(server.serve(stopped));

    let client_cfg = Arc::new(client::Config {
        preferred: Preferred {
            kex: Cow::Borrowed(&[kex::SNTRUP761X25519_SHA512_OPENSSH]),
            ..Preferred::default()
        },
        ..client::Config::default()
    });
    let mut session = client::connect(client_cfg, addr, NoopClient)
        .await
        .expect("connect");
    assert!(
        session
            .authenticate_password(user, "pw")
            .await
            .expect("auth")
            .success()
    );

    let mut results = Vec::new();
    for command in commands {
        let mut channel = session.channel_open_session().await.expect("open channel");
        channel.exec(true, command.as_bytes()).await.expect("exec");
        let (mut stdout, mut stderr, mut status) = (Vec::new(), Vec::new(), None);
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        results.push((
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
            status,
        ));
    }
    let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
    let _ = stop.send(true);
    task.await.expect("join ssh").expect("ssh ok");
    results
}

#[tokio::test]
async fn test_real_ssh_partly_failed_rm_is_persisted() {
    let results = run_as(
        "deploy",
        &[
            "touch /tmp/a /tmp/b",
            "rm /tmp/a /tmp/nope /tmp/b",
            "ls /tmp",
        ],
    )
    .await;
    let (_, stderr, status) = &results[1];
    assert_eq!(
        stderr,
        "rm: cannot remove '/tmp/nope': No such file or directory\n"
    );
    assert_eq!(*status, Some(1));
    assert_eq!(results[2], (String::new(), String::new(), Some(0)));
}

#[tokio::test]
async fn test_real_ssh_tilde_is_the_home_of_the_session_user() {
    let deploy = run_as(
        "deploy",
        &[
            "cat ~/.ssh/config",
            "cat /home/deploy/.ssh/config",
            "echo ~",
        ],
    )
    .await;
    let db = Company::of(&NODE_SECRET).db;
    let entry = format!("Host {}\n    HostName {}\n", db.name, db.address);
    assert!(deploy[0].0.contains(&entry), "{deploy:?}");
    assert_eq!(deploy[0], deploy[1]);
    assert_eq!(deploy[2].0, "/home/deploy\n");

    let root = run_as(
        "root",
        &[
            "echo ~ ~/x",
            "echo k > ~/x && cat /root/x",
            "cd /tmp && cd && pwd",
        ],
    )
    .await;
    assert_eq!(root[0].0, "/root /root/x\n");
    assert_eq!(root[1].0, "k\n");
    assert_eq!(root[2].0, "/root\n");
}

#[tokio::test]
async fn test_real_ssh_service_status_agrees_with_sudo_without_an_llm() {
    let listed = run_as("deploy", &["sudo -l"]).await;
    let (_, unit) = listed[0].0.split_once("/usr/bin/systemctl status ").expect("a unit");
    let unit = unit.split([',', '\n']).next().expect("its name");
    let results = run_as(
        "deploy",
        &[&format!("sudo systemctl status {unit}"), &format!("systemctl status {unit}"), "systemctl status nginx"],
    )
    .await;
    assert!(
        results[0].0.contains("Active: active (running)"),
        "{results:?}"
    );
    assert_eq!(results[0].2, Some(0));
    assert_eq!(results[0].0, results[1].0);
    let not_found = "Unit nginx.service could not be found.\n".to_owned();
    assert_eq!(results[2], (String::new(), not_found, Some(4)));
}

#[tokio::test]
async fn test_real_ssh_chained_commands_share_one_scan_budget() {
    let append = format!("echo {} >> /tmp/f0", "x".repeat(4000));
    let mut commands = vec![append.as_str(); 16];
    let copies: String = (1..15).map(|idx| format!("cp /tmp/f0 /tmp/f{idx};")).collect();
    let searches = "grep -r needle /;".repeat(16);
    commands.extend([copies.as_str(), "echo needle > /tmp/marker", &searches]);
    let results = run_as("deploy", &commands).await;
    let (stdout, _, _) = &results[results.len() - 1];
    // The overlay holds almost 1 MiB, and one typed line reads at most 4 MiB.
    let found = stdout.lines().count();
    assert!((1..=5).contains(&found), "{found} full searches");
}
