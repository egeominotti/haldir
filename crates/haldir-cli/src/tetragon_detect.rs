use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

mod node;

pub(crate) use node::is_node_binary;
use node::NodeUsage;

/// Default backend binaries covered when neither `--backend-binary` nor `--auto-detect` is given.
pub const DEFAULT_BACKEND_BINARIES: &[&str] = &[
    "/usr/sbin/php-fpm",
    "/usr/sbin/php-fpm8.4",
    "/usr/sbin/php-fpm8.3",
    "/usr/sbin/php-fpm8.2",
    "/usr/sbin/php-fpm8.1",
    "/usr/sbin/php-fpm8.0",
    "/usr/sbin/apache2",
    "/usr/sbin/httpd",
    "/usr/sbin/nginx",
    "/usr/bin/caddy",
    "/usr/bin/node",
    "/usr/local/bin/node",
    "/usr/bin/java",
    "/usr/lib/jvm/java-21-openjdk-amd64/bin/java",
    "/usr/lib/jvm/java-21-openjdk-amd64/lib/jspawnhelper",
    "/usr/lib/jvm/java-17-openjdk-amd64/bin/java",
    "/usr/lib/jvm/java-17-openjdk-amd64/lib/jspawnhelper",
    "/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
    "/usr/lib/jvm/java-21-openjdk-arm64/lib/jspawnhelper",
    "/usr/bin/ruby",
    "/usr/bin/gunicorn",
    "/usr/local/bin/gunicorn",
    "/usr/bin/uvicorn",
    "/usr/local/bin/uvicorn",
];

pub(crate) const RCE_CHILD_POSTFIXES: &[&str] = &[
    "/sh", "/bash", "/dash", "/zsh", "/ash", "/busybox", "/curl", "/wget",
    "/nc", "/nc.openbsd", "/nc.traditional", "/ncat", "/socat", "/nmap", "/masscan",
    "/perl", "/ruby", "/python", "/python3",
    "/python3.10", "/python3.11", "/python3.12", "/python3.13", "/python3.14",
];

/// Subset of [`RCE_CHILD_POSTFIXES`] that `npm start` and similar launchers run on every start.
pub(crate) const SHELL_POSTFIXES: &[&str] = &["/sh", "/bash", "/dash", "/zsh", "/ash", "/busybox"];

pub(crate) const WRITABLE_EXEC_PREFIXES: &[&str] = &[
    "/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/", "/memfd:",
];

pub(crate) const FILELESS_FD_EXEC_PREFIXES: &[&str] = &["/proc/", "/dev/fd/"];

/// No container runtime socket: connecting to one does not open a file, so a rule on
/// `security_file_open` never sees it.
pub(crate) const SENSITIVE_HOST_FILES: &[&str] = &[
    "/etc/shadow",
    "/proc/1/environ",
    "/root/.ssh/",
];

/// Linux persistence targets from SigmaHQ Linux rules (`T1574.006`, `T1548.003`, `T1053.003`,
/// `T1543.002`, `T1098.004`). Monitored ONLY on write/create flags (`O_WRONLY|O_RDWR|O_CREAT`)
/// via `sys_openat` so normal `ld.so` startup reads of `/etc/ld.so.preload` never false-positive.
pub(crate) const LINUX_PERSISTENCE_WRITE_FILES: &[&str] = &[
    "/etc/ld.so.preload",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/cron.d/",
    "/etc/crontab",
    "/var/spool/cron/",
    "/etc/systemd/system/",
    "/root/.ssh/authorized_keys",
];

pub(crate) const WEBSHELL_EXTENSIONS: &[&str] = &[
    ".php", ".phtml", ".phar", ".php5", ".php7", ".pht", ".js", ".mjs", ".py", ".so", ".cgi", ".sh",
];

/// Discovered host backend binaries split between dedicated app runtimes and shared
/// system interpreters (such as `/usr/bin/python3.13` running Gunicorn/Uvicorn) that
/// must be gated with `CAP_SYS_ADMIN NotIn` so root OS daemons never false-positive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectedRuntimeBinaries {
    pub binaries: Vec<String>,
    pub unprivileged_binaries: Vec<String>,
    /// `node` binaries that may be started through `npm`, `yarn`, `pnpm` or `pm2`: the shells they
    /// run are part of a normal start and must not be killed.
    pub shell_report_only: Vec<String>,
}

const KNOWN_RUNTIME_REL_PATHS: &[&str] = &[
    "usr/sbin/apache2",
    "usr/sbin/httpd",
    "usr/sbin/nginx",
    "usr/bin/caddy",
    "usr/bin/node",
    "usr/local/bin/node",
    "usr/bin/java",
    "usr/bin/ruby",
    "usr/bin/dotnet",
    "usr/bin/beam.smp",
    "usr/bin/uwsgi",
    "usr/local/bin/uwsgi",
];

const PYTHON_WEB_CMDLINE_MARKERS: &[&str] = &[
    "gunicorn",
    "uvicorn",
    "hypercorn",
    "daphne",
    "uwsgi",
    "fastapi",
    "django",
    "manage.py",
    "flask",
    "celery",
    "starlette",
    "aiohttp",
    "tornado",
    "sanic",
    "quart",
    "wsgi",
    "asgi",
];

/// Automatically pairs OpenJDK's `<jvm_home>/lib/jspawnhelper` alongside every `.../bin/java`
/// entry so `ProcessBuilder` / `Runtime.exec` cannot bypass `bin/java` `matchBinaries`.
pub fn expand_java_spawn_helpers(binaries: &mut Vec<String>) {
    let mut additions = Vec::new();
    for bin in binaries.iter() {
        if let Some(jvm_home) = bin.strip_suffix("/bin/java")
            && !jvm_home.is_empty()
        {
            let candidate = PathBuf::from(format!("{jvm_home}/lib/jspawnhelper"));
            let resolved = fs::canonicalize(&candidate).unwrap_or(candidate);
            let helper_str = resolved.to_string_lossy().into_owned();
            if helper_str.starts_with('/') && !binaries.contains(&helper_str) && !additions.contains(&helper_str) {
                additions.push(helper_str);
            }
        }
    }
    binaries.extend(additions);
}

/// Scans the live host (`/proc` + standard system paths) for active/installed backend runtimes.
pub fn detect_runtime_binaries() -> DetectedRuntimeBinaries {
    detect_runtime_binaries_from(Path::new("/proc"), Path::new("/"))
}

/// Testable runtime discovery scanning a given `proc_root` and filesystem `root_prefix`.
pub fn detect_runtime_binaries_from(
    proc_root: &Path,
    root_prefix: &Path,
) -> DetectedRuntimeBinaries {
    let mut dedicated = BTreeSet::new();
    let mut unpriv = BTreeSet::new();
    let mut node = NodeUsage::default();

    scan_proc_processes(proc_root, &mut dedicated, &mut unpriv, &mut node);
    scan_known_installed_binaries(root_prefix, &mut dedicated);

    let mut binaries: Vec<String> = dedicated.into_iter().collect();
    expand_java_spawn_helpers(&mut binaries);
    let unprivileged_binaries: Vec<String> = unpriv
        .into_iter()
        .filter(|p| !binaries.contains(p))
        .collect();

    let shell_report_only = node.shell_report_only(&binaries);
    DetectedRuntimeBinaries { binaries, unprivileged_binaries, shell_report_only }
}

fn scan_proc_processes(
    proc_root: &Path,
    dedicated: &mut BTreeSet<String>,
    unpriv: &mut BTreeSet<String>,
    node: &mut NodeUsage,
) {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else { continue };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Some(exe_path) = read_resolved_exe(&pid_dir.join("exe")) else { continue };
        let Some(base) = Path::new(&exe_path).file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if is_dedicated_backend_basename(base) {
            if is_node_binary(&exe_path) {
                node.record(&exe_path, &read_proc_cmdline(&pid_dir.join("cmdline")));
            }
            dedicated.insert(exe_path);
        } else if is_python_interpreter_basename(base) {
            let cmdline = read_proc_cmdline(&pid_dir.join("cmdline"));
            if cmdline_is_web_worker(&cmdline) {
                unpriv.insert(exe_path);
            }
        }
    }
}

fn scan_known_installed_binaries(root_prefix: &Path, dedicated: &mut BTreeSet<String>) {
    for rel in KNOWN_RUNTIME_REL_PATHS {
        let full = root_prefix.join(rel);
        if let Some(resolved) = canonicalize_if_file(&full) {
            dedicated.insert(resolved);
        }
    }
    let sbin = root_prefix.join("usr/sbin");
    if let Ok(entries) = fs::read_dir(sbin) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            if fname.to_str().is_some_and(|n| n.starts_with("php-fpm"))
                && let Some(resolved) = canonicalize_if_file(&entry.path())
            {
                dedicated.insert(resolved);
            }
        }
    }
}

fn read_resolved_exe(exe_link: &Path) -> Option<String> {
    let path = fs::canonicalize(exe_link).or_else(|_| fs::read_link(exe_link)).ok()?;
    let raw = path.to_string_lossy();
    let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw).trim();
    if cleaned.starts_with('/') && !cleaned.contains('\n') && !cleaned.contains('"') {
        Some(cleaned.to_owned())
    } else {
        None
    }
}

fn canonicalize_if_file(path: &Path) -> Option<String> {
    let resolved = fs::canonicalize(path).ok()?;
    if !resolved.is_file() {
        return None;
    }
    let raw = resolved.to_string_lossy();
    (raw.starts_with('/') && !raw.contains('\n') && !raw.contains('"')).then(|| raw.into_owned())
}

fn read_proc_cmdline(path: &Path) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let mut out = String::with_capacity(bytes.len());
    for b in bytes {
        out.push(if b == 0 { ' ' } else { char::from(b).to_ascii_lowercase() });
    }
    out
}

fn cmdline_is_web_worker(cmdline_lower: &str) -> bool {
    PYTHON_WEB_CMDLINE_MARKERS
        .iter()
        .any(|marker| cmdline_lower.contains(marker))
}

fn is_dedicated_backend_basename(base: &str) -> bool {
    matches!(
        base,
        "node"
            | "nodejs"
            | "nginx"
            | "caddy"
            | "apache2"
            | "httpd"
            | "java"
            | "jspawnhelper"
            | "ruby"
            | "dotnet"
            | "beam.smp"
            | "uwsgi"
            | "gunicorn"
            | "uvicorn"
            | "puma"
    ) || base.starts_with("php-fpm")
        || is_versioned_ruby(base)
}

fn is_versioned_ruby(base: &str) -> bool {
    base.strip_prefix("ruby")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_python_interpreter_basename(base: &str) -> bool {
    base == "python"
        || base == "python3"
        || base
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}
