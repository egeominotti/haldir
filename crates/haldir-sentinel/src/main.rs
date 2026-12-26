//! Standalone pure-safe Rust `haldir-sentinel` micro-sidecar binary (zero `clap`/`tokio`/`serde`).
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::env;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use haldir_sentinel::hmdl::load_verified_hmdl;
use haldir_sentinel::model::SentinelModel;
use haldir_sentinel::sandbox::{SandboxOutcome, SentinelSandboxPaths, apply_sentinel_sandbox};
use haldir_sentinel::server::{SentinelServerConfig, run_unix_server};
use haldir_sentinel::workers::parse_workers_arg;

const DEFAULT_SOCKET_PATH: &str = "/run/haldir/sentinel.sock";
/// The default `sentinel.tarpit_threshold` of `haldir` (0.92), as calibrated in a model header.
const DEFAULT_TARPIT_PROB_Q16: u16 = 60_292;
const MAX_SECRET_BYTES: u64 = 4_096;
const MIN_SECRET_BYTES: usize = 16;

struct CliArgs {
    socket: PathBuf,
    model: PathBuf,
    model_pk: PathBuf,
    secret_file: PathBuf,
    allow_uid: Option<u32>,
    allow_gid: Option<u32>,
    workers: usize,
    no_sandbox: bool,
}

enum ParseOutcome {
    Run(CliArgs),
    ExitOk,
}

const USAGE: &str = "\
Usage: haldir-sentinel --model <PATH> --model-pk <PATH> --secret-file <PATH> [OPTIONS]

Options:
  --socket <PATH>       Unix domain socket path (default: /run/haldir/sentinel.sock)
  --model <PATH>        Signed .hmdl v1 model file
  --model-pk <PATH>     Raw 1952-byte ML-DSA-65 public key file
  --secret-file <PATH>  Shared verdict MAC keyfile (mode 0600, >= 16 bytes)
  --allow-uid <UID>     Permit connecting peer UID (Linux SO_PEERCRED)
  --allow-gid <GID>     Permit connecting peer GID (Linux SO_PEERCRED)
  --workers <N|auto>    IP-sharded inference workers (1..=32 or 'auto', default: 1)
  --no-sandbox          Disable Linux Landlock ABI::V5 self-confinement
  --version             Print version and exit
  --help, -h            Print help and exit";

fn take_value(
    flag: &str,
    inline: Option<&str>,
    iter: &mut impl Iterator<Item = String>,
) -> Result<String, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("empty value for {flag}"));
        }
        return Ok(val.to_string());
    }
    iter.next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn set_once<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut socket: Option<PathBuf> = None;
    let mut model: Option<PathBuf> = None;
    let mut model_pk: Option<PathBuf> = None;
    let mut secret_file: Option<PathBuf> = None;
    let mut allow_uid: Option<u32> = None;
    let mut allow_gid: Option<u32> = None;
    let mut workers: Option<usize> = None;
    let mut no_sandbox = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--help" || arg == "-h" {
            println!("{USAGE}");
            return Ok(ParseOutcome::ExitOk);
        }
        if arg == "--version" {
            println!("haldir-sentinel {}", env!("CARGO_PKG_VERSION"));
            return Ok(ParseOutcome::ExitOk);
        }
        if arg == "--no-sandbox" {
            no_sandbox = true;
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--socket" => set_once(
                &mut socket,
                PathBuf::from(take_value(flag, inline, &mut iter)?),
                flag,
            )?,
            "--model" => set_once(
                &mut model,
                PathBuf::from(take_value(flag, inline, &mut iter)?),
                flag,
            )?,
            "--model-pk" => set_once(
                &mut model_pk,
                PathBuf::from(take_value(flag, inline, &mut iter)?),
                flag,
            )?,
            "--secret-file" => set_once(
                &mut secret_file,
                PathBuf::from(take_value(flag, inline, &mut iter)?),
                flag,
            )?,
            "--allow-uid" => {
                let raw = take_value(flag, inline, &mut iter)?;
                set_once(&mut allow_uid, parse_u32_flag(flag, &raw)?, flag)?;
            }
            "--allow-gid" => {
                let raw = take_value(flag, inline, &mut iter)?;
                set_once(&mut allow_gid, parse_u32_flag(flag, &raw)?, flag)?;
            }
            "--workers" => {
                let raw = take_value(flag, inline, &mut iter)?;
                set_once(&mut workers, parse_workers_arg(&raw)?, flag)?;
            }
            _ => return Err(format!("unknown argument: {flag}")),
        }
    }

    Ok(ParseOutcome::Run(CliArgs {
        socket: socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        model: model.ok_or_else(|| "--model is required".to_string())?,
        model_pk: model_pk.ok_or_else(|| "--model-pk is required".to_string())?,
        secret_file: secret_file.ok_or_else(|| "--secret-file is required".to_string())?,
        allow_uid,
        allow_gid,
        workers: workers.unwrap_or(1),
        no_sandbox,
    }))
}

fn check_secret_metadata(meta: &fs::Metadata) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err("secret file must not be a symlink".to_string());
    }
    if !meta.file_type().is_file() {
        return Err("secret file must be a regular file".to_string());
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o007 != 0 {
        return Err("secret file must not be world-accessible (mode & 0o007 != 0)".to_string());
    }
    Ok(())
}

fn read_secret_file(path: &Path) -> Result<Vec<u8>, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| format!("secret file metadata failed: {e}"))?;
    check_secret_metadata(&pre)?;
    let file = File::open(path).map_err(|e| format!("secret file open failed: {e}"))?;
    let post = file
        .metadata()
        .map_err(|e| format!("secret file metadata failed: {e}"))?;
    check_secret_metadata(&post)?;
    #[cfg(unix)]
    if pre.dev() != post.dev() || pre.ino() != post.ino() {
        return Err("secret file changed during open".to_string());
    }
    if post.len() > MAX_SECRET_BYTES {
        return Err("secret file exceeds 4096 bytes".to_string());
    }
    let mut raw = Vec::new();
    file.take(MAX_SECRET_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("secret file read failed: {e}"))?;
    if raw.len() as u64 > MAX_SECRET_BYTES {
        return Err("secret file exceeds 4096 bytes".to_string());
    }
    let trimmed = raw.trim_ascii().to_vec();
    if trimmed.len() < MIN_SECRET_BYTES {
        return Err(format!(
            "secret file must contain at least {MIN_SECRET_BYTES} non-whitespace bytes"
        ));
    }
    Ok(trimmed)
}

#[cfg(unix)]
fn install_shutdown_signals(shutdown: &Arc<AtomicBool>) -> Result<(), String> {
    use signal_hook::consts::signal::{SIGINT, SIGTERM};
    use signal_hook::flag::register;

    register(SIGTERM, Arc::clone(shutdown))
        .map_err(|e| format!("failed to register SIGTERM handler: {e}"))?;
    register(SIGINT, Arc::clone(shutdown))
        .map_err(|e| format!("failed to register SIGINT handler: {e}"))?;
    Ok(())
}

#[cfg(not(unix))]
fn install_shutdown_signals(_shutdown: &Arc<AtomicBool>) -> Result<(), String> {
    Err("haldir-sentinel requires a Unix platform".to_string())
}

#[cfg(unix)]
fn run() -> Result<(), (ExitCode, String)> {
    let args = match parse_args(env::args().skip(1)) {
        Ok(ParseOutcome::ExitOk) => return Ok(()),
        Ok(ParseOutcome::Run(a)) => a,
        Err(msg) => return Err((ExitCode::from(2), format!("{msg}\n{USAGE}"))),
    };

    let secret = read_secret_file(&args.secret_file).map_err(|e| (ExitCode::FAILURE, e))?;
    // Verify .hmdl signature + digest BEFORE binding the Unix socket (fail-closed).
    let verified = load_verified_hmdl(&args.model, &args.model_pk)
        .map_err(|e| (ExitCode::FAILURE, format!("model verification failed: {e}")))?;
    let model = SentinelModel::from_verified(&verified)
        .map_err(|e| (ExitCode::FAILURE, format!("model load failed: {e}")))?;
    if verified.header().tarpit_prob_q16 > DEFAULT_TARPIT_PROB_Q16 {
        eprintln!("notice: {}", verified.header().tarpit_threshold_advice());
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    install_shutdown_signals(&shutdown).map_err(|e| (ExitCode::FAILURE, e))?;

    if !args.no_sandbox {
        let outcome = apply_sentinel_sandbox(&SentinelSandboxPaths {
            model_path: args.model.clone(),
            model_pk_path: args.model_pk.clone(),
            secret_file: args.secret_file.clone(),
            socket_path: args.socket.clone(),
        });
        match outcome {
            SandboxOutcome::Enforced { .. } | SandboxOutcome::PartiallyEnforced { .. } => {}
            SandboxOutcome::UnsupportedKernel => {
                eprintln!("warning: landlock unsupported on this kernel; continuing");
            }
            SandboxOutcome::UnsupportedOs => {
                eprintln!("warning: landlock unsupported on this OS; continuing");
            }
            SandboxOutcome::Failed(err) => {
                eprintln!("warning: landlock sandbox failed: {err}; continuing");
            }
        }
    }

    let mut cfg = SentinelServerConfig::new(args.socket, secret);
    cfg.allow_uid = args.allow_uid;
    cfg.allow_gid = args.allow_gid;
    cfg.workers = args.workers;
    run_unix_server(&cfg, &model, shutdown)
        .map_err(|e| (ExitCode::FAILURE, format!("server error: {e}")))
}

#[cfg(not(unix))]
fn run() -> Result<(), (ExitCode, String)> {
    Err((
        ExitCode::FAILURE,
        "haldir-sentinel requires a Unix platform".to_string(),
    ))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            code
        }
    }
}
