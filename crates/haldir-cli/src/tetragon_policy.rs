use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use clap::ValueEnum;

use crate::error::CliError;
use crate::tetragon_detect::{
    DEFAULT_BACKEND_BINARIES, DetectedRuntimeBinaries, FILELESS_FD_EXEC_PREFIXES,
    LINUX_PERSISTENCE_WRITE_FILES, RCE_CHILD_POSTFIXES, SENSITIVE_HOST_FILES, SHELL_POSTFIXES,
    WEBSHELL_EXTENSIONS, WRITABLE_EXEC_PREFIXES, detect_runtime_binaries,
    expand_java_spawn_helpers, is_node_binary,
};

mod yaml;

use yaml::{Placed, Positions, Rule, write_enforce_notes, write_header, write_metadata};

/// Enforcement mode for Haldir's generated Cilium Tetragon anti-RCE / anti-privesc policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TetragonPolicyMode {
    Detect,
    Enforce,
}

/// Parameters controlling `haldir tetragon emit-rce-policy` YAML generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntiRcePolicyOptions {
    pub mode: TetragonPolicyMode,
    pub backend_binaries: Vec<String>,
    pub app_dirs: Vec<String>,
    pub deny_egress: bool,
    pub auto_detect: bool,
}

/// First comment line of every generated file since the rules spare a starting service. `haldir
/// doctor` reports installed files without it.
pub const POLICY_REVISION_MARKER: &str = "# Haldir policy revision: 4";

/// Root masters are recognised by any of these: a service manager or container runtime may have
/// removed `CAP_SYS_PTRACE` or `CAP_SYS_ADMIN`, but a master that is to switch its workers to
/// another user needs `CAP_SETUID`. A worker after that switch holds none of them.
const MASTER_MEMFD_CAPS: &[&str] = &["CAP_SYS_ADMIN", "CAP_SETUID"];
const MASTER_PTRACE_CAPS: &[&str] = &["CAP_SYS_PTRACE", "CAP_SETUID"];
const SYS_ADMIN: &[&str] = &["CAP_SYS_ADMIN"];

/// Renders a Cilium Tetragon `v1alpha1` `TracingPolicy` blocking or auditing backend-agnostic
/// 0-day RCE (shell/dropper spawn, `/tmp`/`memfd:` execution), fileless `sys_execve`/`execveat`,
/// privilege escalation (`sys_ptrace`, `sys_setuid(0)`), host credential reads,
/// optional webshell drop writes (`security_file_permission`), and optional reverse-shell egress.
///
/// In enforcing mode, a rule that would also match a normal service start is detect-only.
pub fn render_anti_rce_policy(opts: &AntiRcePolicyOptions) -> Result<String, CliError> {
    if opts.auto_detect {
        return render_detected_policy(opts, &detect_runtime_binaries());
    }
    render(opts, &[], &[])
}

/// Renders the policy for the runtimes found on a host plus `opts.backend_binaries`.
pub fn render_detected_policy(
    opts: &AntiRcePolicyOptions,
    detected: &DetectedRuntimeBinaries,
) -> Result<String, CliError> {
    let mut merged = detected.binaries.clone();
    for raw in &opts.backend_binaries {
        let p = validate_abs_path(raw, "backend_binary")?.to_owned();
        if !merged.contains(&p) {
            merged.push(p);
        }
    }
    let direct_node: Vec<String> = detected
        .binaries
        .iter()
        .filter(|b| is_node_binary(b) && !detected.shell_report_only.contains(b))
        .cloned()
        .collect();
    let effective = AntiRcePolicyOptions { backend_binaries: merged, auto_detect: false, ..opts.clone() };
    render(&effective, &detected.unprivileged_binaries, &direct_node)
}

/// Renders the Tetragon policy with an additional list of unprivileged-only shared interpreter
/// binaries (e.g. `/usr/bin/python3.13` running Gunicorn/Uvicorn) gated by `CAP_SYS_ADMIN NotIn`.
pub fn render_anti_rce_policy_with_unprivileged(
    opts: &AntiRcePolicyOptions,
    unprivileged_binaries: &[String],
) -> Result<String, CliError> {
    render(opts, unprivileged_binaries, &[])
}

/// `direct_node`: `node` binaries known to run a service without a shell-spawning launcher.
fn render(
    opts: &AntiRcePolicyOptions,
    unprivileged_binaries: &[String],
    direct_node: &[String],
) -> Result<String, CliError> {
    let mut binaries = resolve_binaries(&opts.backend_binaries, unprivileged_binaries.is_empty())?;
    expand_java_spawn_helpers(&mut binaries);
    let mut unpriv = Vec::with_capacity(unprivileged_binaries.len());
    for raw in unprivileged_binaries {
        let p = validate_abs_path(raw, "unprivileged_binary")?.to_owned();
        if !binaries.contains(&p) && !unpriv.contains(&p) {
            unpriv.push(p);
        }
    }

    let app_dirs = normalize_app_dirs(&opts.app_dirs)?;
    let enforce = opts.mode == TetragonPolicyMode::Enforce;
    // Exceptions to `Sigkill`, not needed in detect mode. An exempt binary is absent from the
    // killing rule and has a reporting one of its own, if there is room.
    let split = |exempt: &dyn Fn(&String) -> bool| -> (Vec<String>, Vec<String>) {
        binaries.iter().cloned().partition(|b| enforce && exempt(b))
    };
    let (launcher_node, shell_killed) = split(&|b| is_node_binary(b) && !direct_node.contains(b));
    let (proxies, egress_killed) = split(&|b| is_reverse_proxy(b));

    let rule = |bins, not_caps, arg, kill| Rule { bins, not_caps, args: Vec::from_iter(arg), kill };
    // The same rule for dedicated servers and, with `CAP_SYS_ADMIN` exempt, for shared interpreters.
    let both = |arg: Option<(u32, &'static str, &'static [&'static str])>| {
        [rule(&binaries, &[], arg, enforce), rule(&unpriv, SYS_ADMIN, arg, enforce)]
    };
    let masters_exempt = |caps: &'static [&'static str], arg, kill| {
        [rule(&binaries, caps, arg, kill), rule(&unpriv, caps, arg, kill)]
    };
    let mut hooks = String::with_capacity(8192);
    let y = &mut hooks;
    let mut positions = Positions::default();

    // 1. Web/app worker spawning shells, droppers, or executing from /tmp /dev/shm /memfd:
    let children = |keep: &dyn Fn(&str) -> bool| -> Vec<&str> {
        RCE_CHILD_POSTFIXES.iter().copied().filter(|p| keep(p)).collect()
    };
    let droppers = children(&|p| !SHELL_POSTFIXES.contains(&p));
    // Python servers start their workers by executing the interpreter again.
    let not_python = children(&|p| !p.starts_with("/python"));
    let [dedicated, shared] = both(Some((0, "Prefix", WRITABLE_EXEC_PREFIXES)));
    let shells = positions.write_hook(y, ("security_bprm_check", false), &[(0, "linux_binprm")], None, &[
        dedicated, shared,
        rule(&shell_killed, &[], Some((0, "Postfix", RCE_CHILD_POSTFIXES)), enforce),
        rule(&launcher_node, &[], Some((0, "Postfix", &droppers)), enforce),
        rule(&unpriv, SYS_ADMIN, Some((0, "Postfix", &not_python)), enforce),
        rule(&launcher_node, &[], Some((0, "Postfix", SHELL_POSTFIXES)), false),
    ])?;

    // 1b. Fileless memfd execution via `/proc/self/fd/N`, `/dev/fd/N`, or `execveat`/`fexecve`.
    let fileless = both(Some((0, "Prefix", FILELESS_FD_EXEC_PREFIXES)));
    positions.write_hook(y, ("sys_execve", true), &[(0, "string")], None, &fileless)?;
    let execveat = masters_exempt(SYS_ADMIN, None, enforce);
    positions.write_hook(y, ("sys_execveat", true), &[(1, "string")], None, &execveat)?;

    // 2. Fileless in-memory ELF prep (memfd_create): audit-only for unprivileged workers.
    let memfd = masters_exempt(MASTER_MEMFD_CAPS, None, false);
    positions.write_hook(y, ("sys_memfd_create", true), &[], None, &memfd)?;

    // 3. Process injection / credential scraping (ptrace) by unprivileged workers.
    let ptrace = masters_exempt(MASTER_PTRACE_CAPS, None, enforce);
    positions.write_hook(y, ("sys_ptrace", true), &[], None, &ptrace)?;

    // 4. Root privilege escalation attempt (setuid(0)) by unprivileged workers.
    let setuid = masters_exempt(&["CAP_SETUID"], Some((0, "Equal", &["0"])), enforce);
    positions.write_hook(y, ("sys_setuid", true), &[(0, "int")], None, &setuid)?;

    // 5. Host credential reads by web/app workers.
    let files = both(Some((0, "Prefix", SENSITIVE_HOST_FILES)));
    positions.write_hook(y, ("security_file_open", false), &[(0, "file")], None, &files)?;

    // 5b. Linux persistence write/create guard (SigmaHQ T1574.006/T1548.003/T1053.003/T1543.002).
    // Mask 67 = O_WRONLY (1) | O_RDWR (2) | O_CREAT (64): spares read-only `ld.so` startup opens.
    let persist_rules = [(&binaries, &[][..]), (&unpriv, SYS_ADMIN)].map(|(bins, not_caps)| Rule {
        bins,
        not_caps,
        args: vec![(1, "Prefix", LINUX_PERSISTENCE_WRITE_FILES), (2, "Mask", &["67"])],
        kill: enforce,
    });
    positions.write_hook(y, ("sys_openat", true), &[(1, "string"), (2, "int")], None, &persist_rules)?;

    // 6. Optional webshell drop / code immutability guard inside configured app directories.
    if !app_dirs.is_empty() {
        let dirs: Vec<&str> = app_dirs.iter().map(String::as_str).collect();
        let writes = [(&binaries, &[][..]), (&unpriv, SYS_ADMIN)].map(|(bins, not_caps)| Rule {
            bins,
            not_caps,
            args: vec![(0, "Prefix", &dirs), (0, "Postfix", WEBSHELL_EXTENSIONS), (1, "Mask", &["2"])],
            kill: enforce,
        });
        let args = [(0, "file"), (1, "int")];
        positions.write_hook(y, ("security_file_permission", false), &args, None, &writes)?;
    }

    // 7. Optional outbound reverse-shell / C2 egress guard (non-loopback TCP connect).
    let mut egress = Placed::NotNeeded;
    if opts.deny_egress {
        let outside = || Some((0, "NotDAddr", &["127.0.0.0/8", "::1/128"][..]));
        // TCP cannot connect to the broadcast address.
        let never = Some(("DAddr", "255.255.255.255/32"));
        egress = positions.write_hook(y, ("tcp_connect", false), &[(0, "sock")], never, &[
            rule(&unpriv, SYS_ADMIN, outside(), enforce),
            rule(&egress_killed, &[], outside(), enforce),
            rule(&proxies, &[], outside(), false),
        ])?;
    }

    let mut out = String::with_capacity(hooks.len() + 4096);
    write_header(&mut out, enforce);
    if enforce {
        write_enforce_notes(&mut out, (&launcher_node, shells), (&proxies, egress), !app_dirs.is_empty());
    }
    write_metadata(&mut out, enforce);
    out.push_str(&hooks);
    Ok(out)
}

/// Caddy contacts its ACME authority while starting, nginx and Caddy their upstreams at any time.
fn is_reverse_proxy(path: &str) -> bool {
    matches!(Path::new(path).file_name().and_then(|s| s.to_str()), Some("caddy" | "nginx"))
}

/// Renders and optionally writes the generated Tetragon anti-RCE policy YAML cleanly to disk.
pub fn emit_anti_rce_policy(
    opts: &AntiRcePolicyOptions,
    output: Option<&Path>,
) -> Result<String, CliError> {
    let yaml = render_anti_rce_policy(opts)?;
    if let Some(path) = output {
        if let Ok(meta) = fs::symlink_metadata(path) && meta.file_type().is_symlink() {
            return Err(CliError::Config(format!(
                "refusing to write policy through symlink `{}`",
                path.display()
            )));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        let mut file = OpenOptions::new()
            .write(true).create(true).truncate(true)
            .open(path)
            .map_err(|err| CliError::io(path, err))?;
        file.write_all(yaml.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|err| CliError::io(path, err))?;
    }
    Ok(yaml)
}

fn resolve_binaries(custom: &[String], use_defaults_if_empty: bool) -> Result<Vec<String>, CliError> {
    if custom.is_empty() {
        return Ok(if use_defaults_if_empty {
            DEFAULT_BACKEND_BINARIES.iter().map(|s| (*s).to_owned()).collect()
        } else {
            Vec::new()
        });
    }
    let mut out = Vec::with_capacity(custom.len());
    for raw in custom {
        out.push(validate_abs_path(raw, "backend_binary")?.to_owned());
    }
    Ok(out)
}

fn normalize_app_dirs(dirs: &[String]) -> Result<Vec<String>, CliError> {
    let mut out = Vec::with_capacity(dirs.len());
    for raw in dirs {
        let p = validate_abs_path(raw, "app_dir")?;
        let trimmed = p.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(CliError::Config("app_dir must not be root `/`".to_owned()));
        }
        out.push(format!("{trimmed}/"));
    }
    Ok(out)
}

fn validate_abs_path<'a>(raw: &'a str, field: &str) -> Result<&'a str, CliError> {
    let p = raw.trim();
    if p.is_empty() || !p.starts_with('/') {
        return Err(CliError::Config(format!("{field} `{raw}` must be an absolute path")));
    }
    if p == "/" {
        return Err(CliError::Config(format!("{field} must not be root `/`")));
    }
    if p.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'"' | b'\\' | b'\0')) {
        return Err(CliError::Config(format!("{field} `{raw}` contains forbidden characters")));
    }
    Ok(p)
}
