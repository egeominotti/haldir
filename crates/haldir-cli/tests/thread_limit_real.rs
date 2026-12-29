//! The daemon under the limit of threads that `docker-compose.yml` gives it (`pids_limit: 128`).
//! `TOKIO_WORKER_THREADS` stands for the number of processors, which no test can have at will.
#![cfg(target_os = "linux")]

mod inline_site;

use std::fs;
use std::process::Command;

use inline_site::*;

/// Nobody else on the machine may have it: the limit is for all processes of a user together.
const USER: &str = "61234";

/// The daemon as an ordinary user who may have 128 threads. `None` where the test may not do that.
fn limited(site: &Site, workers: &str) -> Option<Command> {
    let run = |program: &str, args: &[&str]| Command::new(program).args(args).status().is_ok_and(|s| s.success());
    let dir = site.dir.path().to_str().expect("path");
    let own = site.file("haldir");
    fs::copy(env!("CARGO_BIN_EXE_haldir"), &own).expect("a copy that the user may run");
    let as_user = ["--nproc=128", "setpriv", "--reuid", USER, "--regid", USER, "--clear-groups"];
    if !run("chown", &["-R", &format!("{USER}:{USER}"), dir]) || !run("prlimit", &[&as_user[..], &["true"]].concat()) {
        eprintln!("skipped: no right to run a program as another user");
        return None;
    }
    let as_usual = site.haldir(&["run", "--quiet"]);
    let mut command = Command::new("prlimit");
    command.args(as_user).arg(own).args(as_usual.get_args()).current_dir(dir).env("TOKIO_WORKER_THREADS", workers);
    command.envs(as_usual.get_envs().filter_map(|(name, value)| Some((name, value?))));
    Some(command)
}

/// 60 is `MAX_WORKERS` in `main.rs`, the most that Haldir takes by itself. With 200 the daemon ended at each
/// start: `OS can't spawn worker thread`.
#[test]
fn the_most_workers_that_haldir_takes_by_itself_fit_into_the_limit_of_the_container() {
    let site = Site::new("");
    let Some(command) = limited(&site, "60") else { return };
    let _daemon = site.started(site.launch_as(command));
    assert!(site.serves("203.0.113.5"), "{}", site.log());
}
