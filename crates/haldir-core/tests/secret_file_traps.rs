use haldir_core::{
    ExploitTrapKind, detect_high_confidence_exploit, is_probeable_script_path,
    is_suspicious_secret_path,
};
use proptest::prelude::*;

fn trapped(path: &str) -> Option<ExploitTrapKind> {
    detect_high_confidence_exploit(path, &[("user-agent", "Mozilla/5.0 Chrome/131.0.0.0")])
}

#[track_caller]
fn assert_trap(path: &str) {
    assert_eq!(trapped(path), Some(ExploitTrapKind::SecretFileProbe), "must trap {path}");
}

#[track_caller]
fn assert_only_counted(path: &str) {
    assert_eq!(trapped(path), None, "must not trap on one request: {path}");
    assert!(is_suspicious_secret_path(path), "must count toward the probe threshold: {path}");
}

#[track_caller]
fn assert_clean(path: &str) {
    assert_eq!(trapped(path), None, "false positive trap: {path}");
    assert!(!is_suspicious_secret_path(path), "false positive count: {path}");
}

#[test]
fn production_misses_of_v036_are_trapped() {
    for path in [
        "/.env", "/api/.env", "/backend/.env", "/public/.env", "/app/.env", "/v1/.env",
        "/httpdocs/.env", "/.env.aws", "/sftp-config.json", "/public/sftp-config.json",
        "/.vscode/sftp.json", "/.ftpconfig", "/.ftpquota", "/.idea/deployment.xml", "/backup.zip",
        "/.npmrc",
    ] {
        assert_trap(path);
    }
}

#[test]
fn secret_dotfiles_and_credential_directories_trap_at_any_depth() {
    for path in [
        "/a/b/c/d/.env", "/.env/", "//.env", "/%2eenv", "/%252eEnv", "/.ENV?x=1", "/a+b/.env",
        "/.env~", "/.env1", "/.envrc", "/.env_old", "/.env-prod", "/.env.prod.bak", "/.env.stripe",
        "/.env.php", "/.git", "/.git/", "/.git/logs/HEAD", "/static../.git/objects/pack/", "/.hg/store",
        "/.ssh/id_rsa", "/.ssh/authorized_keys", "/keys/id_ed25519", "/.aws/config", "/.kube/config",
        "/.docker/config.json", "/.htpasswd", "/admin/.htpasswd", "/.pgpass", "/.bash_history",
        "/.git-credentials", "/site/.vscode/ftp-sync.json", "/.idea/dataSources.xml",
        "/.idea/webServers.xml", "/wiki/.git/config", "/wp-config.php.bak", "/.wp-config.php.swp",
        "/dump.sql.tar.gz", "/a/b/blob/x/../../../../.env",
    ] {
        assert_trap(path);
    }
}

#[test]
fn encoded_query_marks_do_not_hide_the_rest_of_the_path() {
    for path in [
        "/x%3f/../.env", "/x%23/../.env", "/x%3F/../.git/config", "/x%253f/../.env",
        "/x%3f%2f..%2f.env", "/x%%33f/../.env", "/x%3f/../.env?a=1", "/a+b/x%3f/../.env",
        "/.env%3f", "/.env%23x",
    ] {
        assert_trap(path);
    }
    assert_eq!(trapped("/x%3f/../alfa.php"), Some(ExploitTrapKind::WebshellProbe));
    for path in [
        "/faq/what-is-x%3f", "/faq/what%3f/../why%3f", "/c%23/../f%23/intro",
        "/redirect/https%3A%2F%2Fexample.com%2Fget%3Ffile%3Dreport.sql",
        "/ok?next=%3f/../.env",
    ] {
        assert_eq!(trapped(path), None, "{path}");
    }
}

/// Pages make browsers load these: Homer its `assets/config.yml`, Decap CMS the `config.yml` beside
/// its page, wherever that is.
#[test]
fn settings_that_browsers_load_are_counted_but_not_trapped() {
    for path in [
        "/assets/config.yml", "/homer/assets/config.yml?t=1", "/cms/config.yml", "/static/config.yaml",
        "/public/config.toml", "/blog/decap-cms/config.yml", "/dist/config.yml",
    ] {
        assert_only_counted(path);
    }
    for path in [
        "/config.yaml", "/config.toml", "/app/config.yml", "/config/config.yml", "/assets/../config.yml",
        "/assets/x/config.yml", "/my-assets/config.yml", "/assets/secrets.yaml", "/assets/web.config",
        "/assets/.git/config.yml",
    ] {
        assert_trap(path);
    }
}

/// Decap (Netlify) CMS loads its settings from `config.yml` beside its admin page.
#[test]
fn cms_settings_next_to_the_admin_page_are_counted_but_not_trapped() {
    for path in ["/admin/config.yml", "/static/admin/config.yml", "/admin/config.yml?v=2"] {
        assert_only_counted(path);
    }
    for path in [
        "/config.yml", "/api/x/config.yml", "/admin/config.yaml", "/myadmin/config.yml",
        "/admin/../config.yml", "/admin/.git/config.yml",
    ] {
        assert_trap(path);
    }
}

#[test]
fn only_archives_named_entirely_as_backups_at_the_web_root_trap() {
    for path in [
        "/backup.tar.gz", "/backups.rar", "/db_backup.zip", "/site-backup.7z", "/dump.gz",
        "/backup-2026-01-15.zip", "/backup20260115.tgz", "/full_backup.tar", "/public/backup.zip",
        "/public_html.zip", "/wwwroot.rar",
    ] {
        assert_trap(path);
    }
    // Admin panels, plugin shops and release pages can serve these.
    for path in [
        "/downloads/backup.zip", "/admin/backups/backup-2026-01-15.zip", "/plugin/backup.1.2.3.zip",
        "/backup-1.2.3.zip", "/www.zip", "/site.tar.gz", "/db.zip", "/old.zip",
    ] {
        assert_only_counted(path);
    }
}

#[test]
fn ambiguous_files_are_counted_but_never_trapped_alone() {
    for path in [
        "/.env.example", "/docs/.env.sample", "/.env.local.example", "/.env.js", "/.env-guide",
        "/config/prod.env", "/.gitignore", "/.gitconfig", "/.htaccess", "/.DS_Store", "/.bashrc",
        "/.vscode/settings.json", "/.idea/workspace.xml", "/index.html.old", "/app.bak",
        "/wiki/.htpasswd",
        // Apache's own page, or that of a game or a host which shows the state of its servers.
        "/server-status", "/en/server-status", "/Server-Status?auto",
    ] {
        assert_only_counted(path);
        assert!(!is_probeable_script_path(path, None));
    }
}

#[test]
fn legitimate_paths_are_neither_trapped_nor_counted() {
    for path in [
        "/", "/index.html", "/robots.txt", "/sitemap.xml", "/favicon.ico",
        "/.well-known/acme-challenge/x7Gk_-tok", "/.well-known/security.txt",
        "/.well-known/assetlinks.json", "/.well-known/apple-app-site-association",
        "/.well-known/openid-configuration", "/files/catalogue.zip", "/downloads/backup-guide.zip",
        "/backup-guide.zip", "/downloads/backup-manager-pro-2.1.zip", "/releases/v1.2.3.tar.gz",
        "/%D1%80%D1%83%D0%BA-backup.zip", "/blog/how-to-use-env-files", "/blog/what-is-a.env-file",
        "/blog/backup", "/backup/", "/backups", "/blog/wp-config-explained", "/product/environment",
        "/env", "/env.js", "/__ENV.js", "/environment.ts", "/assets/env.4f2a.js",
        "/assets/main.js.map", "/assets/backup.svg", "/assets/index-BackUp1.css.map",
        "/.environment", "/keys/id_rsa.pub",
        "/.ssh/id_ed25519.pub", "/search?q=/.env", "/~alice/", "/git/config", "/repo.git/HEAD",
        "/blog/how-to-backup-your-photos/", "/docs/environment/", "/assets/app.js.map",
        "/wp-json/wp/v2/posts?page=2", "/?s=env+jacket",
        // Code forges and file sync show or transfer these files to their own users.
        "/acme/shop/blob/main/.env.example", "/acme/shop/src/branch/main/.vscode/sftp.json",
        "/group/project/-/raw/main/.npmrc", "/remote.php/dav/files/alice/app/.git/HEAD",
    ] {
        assert_clean(path);
    }
}

#[test]
fn webshell_and_recon_probes_keep_their_kind() {
    for path in [
        "/alfa.php", "/index.php.bak", "/wp-content/debug.log", "/actuator/env", "/phpinfo.php",
        "/wp-content/uploads/x.php",
    ] {
        assert_eq!(trapped(path), Some(ExploitTrapKind::WebshellProbe), "{path}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Depth, letter case and percent-encoding never hide a dotenv file.
    #[test]
    fn dotenv_traps_under_any_directory(
        dirs in prop::collection::vec("[a-z][a-z0-9_-]{0,9}", 0..5),
        encode in prop::collection::vec(any::<bool>(), 4),
        upper in any::<bool>(),
    ) {
        prop_assume!(!dirs.iter().any(|d| matches!(d.as_str(), "wiki" | "blob" | "raw" | "blame" | "tree" | "commits" | "edit")));
        let name: String = ".env".chars().zip(&encode).map(|(c, enc)| {
            let c = if upper { c.to_ascii_uppercase() } else { c };
            if *enc { format!("%{:02X}", c as u32) } else { c.to_string() }
        }).collect();
        let path = dirs.iter().fold(String::new(), |acc, d| acc + "/" + d) + "/" + &name;
        prop_assert_eq!(trapped(&path), Some(ExploitTrapKind::SecretFileProbe), "{}", path);
    }

    /// Slugs, media and ordinary documents never match, whatever words they contain.
    #[test]
    fn slugs_and_assets_are_clean(
        dirs in prop::collection::vec("(blog|shop|env|backup|files|[a-z0-9]{1,8})", 0..4),
        stem in "(env|backup|git|secret|config|[a-z0-9]{1,8})(-(env|backup|key|[a-z0-9]{1,8})){0,3}",
        ext in "(|/|\\.html|\\.js|\\.css|\\.js\\.map|\\.png|\\.webp|\\.pdf|\\.woff2|\\.json)",
    ) {
        let path = dirs.iter().fold(String::new(), |acc, d| acc + "/" + d) + "/" + &stem + &ext;
        prop_assert_eq!(trapped(&path), None, "{}", path);
        prop_assert!(!is_suspicious_secret_path(&path), "{}", path);
    }

    #[test]
    fn arbitrary_input_never_panics(raw in ".{0,600}") {
        let _ = trapped(&raw);
        let _ = is_suspicious_secret_path(&raw);
    }
}
