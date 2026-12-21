use std::path::PathBuf;

use haldir_cli::sandbox_exec::{BackendSandboxOptions, build_backend_sandbox_plan};
use haldir_cli::tetragon_policy::{
    AntiRcePolicyOptions, TetragonPolicyMode, emit_anti_rce_policy, render_anti_rce_policy,
};
use tempfile::TempDir;

#[test]
fn tetragon_anti_rce_policy_renders_detect_and_enforce_variants_with_valid_hooks() {
    let detect_yaml = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Detect,
        backend_binaries: Vec::new(),
        app_dirs: Vec::new(),
        deny_egress: false,
    })
    .expect("render detect policy");

    assert!(detect_yaml.contains("apiVersion: cilium.io/v1alpha1"));
    assert!(detect_yaml.contains("kind: TracingPolicy"));
    assert!(detect_yaml.contains("name: \"haldir-anti-rce\""));
    assert!(detect_yaml.contains("call: \"security_bprm_check\""));
    assert!(detect_yaml.contains("call: \"sys_memfd_create\""));
    assert!(detect_yaml.contains("call: \"sys_ptrace\""));
    assert!(detect_yaml.contains("call: \"sys_setuid\""));
    assert!(detect_yaml.contains("call: \"security_file_open\""));
    assert!(detect_yaml.contains("operator: \"In\""));
    assert!(
        !detect_yaml.contains("matchBinaries:\n            - operator: \"Prefix\""),
        "matchBinaries must use `In` to avoid Linux 6.12 string_prefix_map_8 overflow"
    );
    assert!(detect_yaml.contains("/usr/sbin/php-fpm8.4"));
    assert!(detect_yaml.contains("/usr/sbin/php-fpm8.3"));
    assert!(detect_yaml.contains("/usr/bin/node"));
    assert!(
        !detect_yaml.contains("\"/usr/bin/python\"") && !detect_yaml.contains("\"/usr/local/bin/python\""),
        "default backend binaries must not include bare /usr/bin/python (root OS daemons)"
    );
    assert!(detect_yaml.contains("/memfd:"));
    assert!(
        !detect_yaml.contains("action: Sigkill"),
        "detect mode must never emit Sigkill"
    );

    let enforce_yaml = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Enforce,
        backend_binaries: vec!["/usr/sbin/php-fpm8.4".to_owned()],
        app_dirs: vec!["/var/www/html/wp-content/uploads".to_owned()],
        deny_egress: true,
    })
    .expect("render enforce policy");

    assert!(enforce_yaml.contains("name: \"haldir-anti-rce-enforce\""));
    assert!(enforce_yaml.contains("action: Sigkill"));
    assert!(enforce_yaml.contains("call: \"security_file_permission\""));
    assert!(enforce_yaml.contains("/var/www/html/wp-content/uploads/"));
    assert!(enforce_yaml.contains("operator: \"Mask\""));
    assert!(enforce_yaml.contains("call: \"tcp_connect\""));
    assert!(enforce_yaml.contains("NotDAddr"));
    assert!(enforce_yaml.contains("127.0.0.0/8"));

    // Writes cleanly to disk.
    let dir = TempDir::new().expect("tempdir");
    let out_file = dir.path().join("anti-rce.yaml");
    emit_anti_rce_policy(
        &AntiRcePolicyOptions {
            mode: TetragonPolicyMode::Detect,
            backend_binaries: Vec::new(),
            app_dirs: vec!["/var/www/html".to_owned()],
            deny_egress: false,
        },
        Some(&out_file),
    )
    .expect("emit to file");
    let written = std::fs::read_to_string(&out_file).expect("read yaml");
    assert!(written.contains("security_file_permission"));
}

#[test]
fn tetragon_anti_rce_policy_rejects_unsafe_paths_and_injections() {
    let bad_relative = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Detect,
        backend_binaries: Vec::new(),
        app_dirs: vec!["var/www/html".to_owned()],
        deny_egress: false,
    });
    assert!(bad_relative.is_err(), "relative app_dir must be rejected");

    let bad_root = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Enforce,
        backend_binaries: Vec::new(),
        app_dirs: vec!["/".to_owned()],
        deny_egress: false,
    });
    assert!(bad_root.is_err(), "root `/` app_dir must be rejected");

    let bad_newline = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Detect,
        backend_binaries: vec!["/usr/bin/node\n- evil".to_owned()],
        app_dirs: Vec::new(),
        deny_egress: false,
    });
    assert!(bad_newline.is_err(), "newline injection in binary path must be rejected");
}

#[test]
fn backend_sandbox_plan_enforces_wx_separation_and_rejects_root_rw() {
    let dir = TempDir::new().expect("tempdir");
    let app = dir.path().join("app");
    let uploads = dir.path().join("uploads");
    std::fs::create_dir_all(&app).expect("mkdir app");
    std::fs::create_dir_all(&uploads).expect("mkdir uploads");

    let plan = build_backend_sandbox_plan(&BackendSandboxOptions {
        ro_paths: vec![app.clone()],
        rw_paths: vec![uploads.clone()],
        exec_dirs: vec![PathBuf::from("/usr/bin")],
        include_default_sys: false,
        strict: false,
        command: vec!["/usr/bin/env".to_owned()],
    })
    .expect("build plan");

    assert!(plan.ro_paths.iter().any(|p| p == &app));
    assert!(plan.rw_paths.iter().any(|p| p == &uploads));
    assert!(plan.exec_paths.iter().any(|p| p == &PathBuf::from("/usr/bin")));
    assert!(
        !plan.exec_paths.iter().any(|p| p == &uploads),
        "writable path must never receive execute permission"
    );

    // Reject root `/` in `--rw`.
    let root_rw = build_backend_sandbox_plan(&BackendSandboxOptions {
        ro_paths: Vec::new(),
        rw_paths: vec![PathBuf::from("/")],
        exec_dirs: Vec::new(),
        include_default_sys: false,
        strict: false,
        command: vec!["/bin/true".to_owned()],
    });
    assert!(root_rw.is_err(), "root `/` in --rw must be rejected");

    // Reject empty command.
    let empty_cmd = build_backend_sandbox_plan(&BackendSandboxOptions {
        ro_paths: Vec::new(),
        rw_paths: Vec::new(),
        exec_dirs: Vec::new(),
        include_default_sys: true,
        strict: false,
        command: Vec::new(),
    });
    assert!(empty_cmd.is_err(), "empty command must be rejected");
}

#[test]
fn cli_binary_runs_tetragon_emit_sandbox_dry_run_and_check_response_dlp() {
    let bin = env!("CARGO_BIN_EXE_haldir");
    let dir = TempDir::new().expect("tempdir");

    // 1. `haldir tetragon emit-rce-policy`
    let tet = std::process::Command::new(bin)
        .args(["tetragon", "emit-rce-policy", "--mode", "detect", "--app-dir", "/var/www/html"])
        .output()
        .expect("run haldir tetragon");
    assert!(tet.status.success(), "stderr: {}", String::from_utf8_lossy(&tet.stderr));
    let tet_out = String::from_utf8_lossy(&tet.stdout);
    assert!(tet_out.contains("haldir-anti-rce"));
    assert!(tet_out.contains("security_file_permission"));

    // 2. `haldir sandbox --dry-run --json`
    let sb = std::process::Command::new(bin)
        .args([
            "sandbox",
            "--ro",
            dir.path().to_str().expect("utf8 path"),
            "--dry-run",
            "--json",
            "--",
            "/bin/echo",
            "ok",
        ])
        .output()
        .expect("run haldir sandbox");
    assert!(sb.status.success(), "stderr: {}", String::from_utf8_lossy(&sb.stderr));
    let sb_json: serde_json::Value = serde_json::from_slice(&sb.stdout).expect("parse sandbox json");
    assert_eq!(sb_json["command"], "/bin/echo");
    assert_eq!(sb_json["no_new_privs"], true);

    // 3. `haldir check --response-body`
    let cfg_path = dir.path().join("haldir.toml");
    std::fs::write(
        &cfg_path,
        "mode = \"inline\"\nshadow_mode = false\n[http]\nupstream_url = \"http://127.0.0.1:8080\"\n[waf]\nresponse_dlp_enabled = true\nresponse_dlp_mode = \"block\"\n",
    )
    .expect("write cfg");
    let chk = std::process::Command::new(bin)
        .args([
            "check",
            "--config",
            cfg_path.to_str().expect("cfg"),
            "--uri",
            "/product/1",
            "--response-body",
            "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
            "--json",
        ])
        .output()
        .expect("run haldir check");
    assert!(chk.status.success(), "stderr: {}", String::from_utf8_lossy(&chk.stderr));
    let chk_json: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("parse check json");
    assert_eq!(chk_json["decision"], "block");
    assert_eq!(chk_json["matched"], "response_dlp:unix_passwd:etc_passwd_records");
}
