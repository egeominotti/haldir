use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::profiles::InitProfile;

/// Reverse proxy or ingress controller detected on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProxy {
    Caddy,
    Nginx,
    Apache,
    Traefik,
    Envoy,
    Haproxy,
    K8s,
    None,
}

impl DetectedProxy {
    /// Canonical proxy name matching `install.sh --print-proxy <name>`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Caddy => "caddy",
            Self::Nginx => "nginx",
            Self::Apache => "apache",
            Self::Traefik => "traefik",
            Self::Envoy => "envoy",
            Self::Haproxy => "haproxy",
            Self::K8s => "k8s",
            Self::None => "none",
        }
    }

    /// Returns `true` when Haldir should wire behind an existing front-door proxy.
    pub const fn uses_forward_auth(self) -> bool {
        !matches!(self, Self::None | Self::Apache)
    }
}

/// Result of zero-touch host proxy & application stack auto-discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackDiscovery {
    pub proxy: DetectedProxy,
    pub profile: InitProfile,
    pub detected_stacks: Vec<String>,
    pub suggested_app_dirs: Vec<String>,
    /// A PHP site with a script for each page is here, perhaps beside a WordPress.
    pub script_pages: bool,
    pub forward_auth: bool,
}

/// Discovers the reverse proxy and backend application stacks installed on the current host.
pub fn discover_host_stack() -> StackDiscovery {
    let path_dirs = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default();
    discover_host_stack_from(Path::new("/"), &path_dirs)
}

/// Testable host discovery against a custom filesystem `root_prefix` and `path_dirs`.
pub fn discover_host_stack_from(root_prefix: &Path, path_dirs: &[PathBuf]) -> StackDiscovery {
    let proxy = detect_proxy_from(root_prefix, path_dirs);
    let mut stacks = BTreeSet::new();
    let mut app_dirs = BTreeSet::new();

    let script_pages = scan_web_roots(root_prefix, &mut stacks, &mut app_dirs);
    scan_runtime_binaries(root_prefix, path_dirs, &mut stacks);

    if proxy == DetectedProxy::K8s
        || root_prefix.join("etc/kubernetes").is_dir()
        || has_exec(path_dirs, "kubelet")
    {
        stacks.insert("kubernetes".to_owned());
    }

    let profile = choose_profile(&stacks, proxy);
    StackDiscovery {
        proxy,
        profile,
        detected_stacks: stacks.into_iter().collect(),
        suggested_app_dirs: app_dirs.into_iter().collect(),
        script_pages,
        forward_auth: proxy.uses_forward_auth(),
    }
}

fn detect_proxy_from(root: &Path, path_dirs: &[PathBuf]) -> DetectedProxy {
    if has_exec(path_dirs, "caddy") || root.join("etc/caddy/Caddyfile").is_file() {
        DetectedProxy::Caddy
    } else if has_exec(path_dirs, "nginx") || root.join("etc/nginx/nginx.conf").is_file() {
        DetectedProxy::Nginx
    } else if has_exec(path_dirs, "apache2")
        || has_exec(path_dirs, "httpd")
        || root.join("etc/apache2/apache2.conf").is_file()
        || root.join("etc/httpd/conf/httpd.conf").is_file()
    {
        DetectedProxy::Apache
    } else if has_exec(path_dirs, "traefik") || root.join("etc/traefik").is_dir() {
        DetectedProxy::Traefik
    } else if has_exec(path_dirs, "haproxy") || root.join("etc/haproxy/haproxy.cfg").is_file() {
        DetectedProxy::Haproxy
    } else if has_exec(path_dirs, "envoy") || root.join("etc/envoy").is_dir() {
        DetectedProxy::Envoy
    } else if has_exec(path_dirs, "kubectl")
        || has_exec(path_dirs, "kubelet")
        || root.join("etc/kubernetes").is_dir()
    {
        DetectedProxy::K8s
    } else {
        DetectedProxy::None
    }
}

/// Whether one of them has a script for each page.
fn scan_web_roots(root: &Path, stacks: &mut BTreeSet<String>, app_dirs: &mut BTreeSet<String>) -> bool {
    let (mut candidate_dirs, mut script_pages) = (Vec::new(), false);
    for base in ["var/www/html", "var/www", "srv", "opt", "app"] {
        let p = root.join(base);
        if !p.is_dir() {
            continue;
        }
        candidate_dirs.push(p.clone());
        if let Ok(entries) = fs::read_dir(&p) {
            for e in entries.flatten().take(64) {
                let child = e.path();
                if child.is_dir() {
                    candidate_dirs.push(child);
                }
            }
        }
    }

    for dir in candidate_dirs {
        script_pages |= !is_routed_php(&dir) && !dir.parent().is_some_and(is_routed_php) && has_script_pages(&dir);
        if dir.join("wp-config.php").is_file() {
            stacks.insert("wordpress".to_owned());
            let uploads = dir.join("wp-content/uploads");
            if uploads.is_dir() {
                app_dirs.insert(strip_root_prefix(root, &uploads));
            }
        }
        if dir.join("artisan").is_file() {
            stacks.insert("laravel".to_owned());
        }
        if dir.join("package.json").is_file() {
            stacks.insert("nodejs".to_owned());
            if dir.join("next.config.js").is_file()
                || dir.join("next.config.mjs").is_file()
                || dir.join("next.config.ts").is_file()
            {
                stacks.insert("nextjs".to_owned());
            }
        }
        if dir.join("pyproject.toml").is_file()
            || dir.join("requirements.txt").is_file()
            || dir.join("manage.py").is_file()
        {
            stacks.insert("python".to_owned());
        }
        if dir.join("pom.xml").is_file()
            || dir.join("build.gradle").is_file()
            || dir.join("build.gradle.kts").is_file()
        {
            stacks.insert("java".to_owned());
        }
        if dir.join("Gemfile").is_file() {
            stacks.insert("ruby".to_owned());
        }
        if dir.join("go.mod").is_file() {
            stacks.insert("go".to_owned());
        }
    }
    script_pages
}

/// WordPress and Laravel send every page through one script.
fn is_routed_php(dir: &Path) -> bool {
    ["wp-config.php", "wp-login.php", "artisan"].iter().any(|name| dir.join(name).is_file())
}

fn has_script_pages(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().map(|e| e.path()).any(|p| {
            p.extension().is_some_and(|e| e == "php") && p.file_name().is_some_and(|n| n != "index.php") && p.is_file()
        })
    })
}

fn scan_runtime_binaries(root: &Path, path_dirs: &[PathBuf], stacks: &mut BTreeSet<String>) {
    if root.join("etc/php").is_dir() || has_exec(path_dirs, "php-fpm") {
        stacks.insert("php".to_owned());
    }
    if has_exec(path_dirs, "node") {
        stacks.insert("nodejs".to_owned());
    }
    if has_exec(path_dirs, "gunicorn") || has_exec(path_dirs, "uvicorn") {
        stacks.insert("python".to_owned());
    }
    if has_exec(path_dirs, "java") {
        stacks.insert("java".to_owned());
    }
    if has_exec(path_dirs, "ruby") {
        stacks.insert("ruby".to_owned());
    }
    if has_exec(path_dirs, "dotnet") {
        stacks.insert("dotnet".to_owned());
    }
}

fn choose_profile(stacks: &BTreeSet<String>, proxy: DetectedProxy) -> InitProfile {
    if stacks.contains("wordpress") {
        InitProfile::Wordpress
    } else if proxy == DetectedProxy::K8s || stacks.contains("kubernetes") {
        InitProfile::K8s
    } else if stacks.iter().any(|s| {
        matches!(
            s.as_str(),
            "laravel" | "nodejs" | "nextjs" | "python" | "java" | "ruby" | "go" | "dotnet" | "php"
        )
    }) {
        InitProfile::Api
    } else {
        InitProfile::Default
    }
}

fn has_exec(path_dirs: &[PathBuf], name: &str) -> bool {
    path_dirs.iter().any(|dir| dir.join(name).is_file())
}

fn strip_root_prefix(root: &Path, path: &Path) -> String {
    if root == Path::new("/") {
        return path.display().to_string();
    }
    path.strip_prefix(root)
        .map(|rel| format!("/{}", rel.display()))
        .unwrap_or_else(|_| path.display().to_string())
}
