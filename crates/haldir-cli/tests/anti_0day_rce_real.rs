use std::path::{Path, PathBuf};

use haldir_cli::sandbox_exec::{
    BackendSandboxOptions, BackendSandboxPlan, build_backend_sandbox_plan,
};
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
        auto_detect: false,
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
        auto_detect: false,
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
            auto_detect: false,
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
        auto_detect: false,
    });
    assert!(bad_relative.is_err(), "relative app_dir must be rejected");

    let bad_root = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Enforce,
        backend_binaries: Vec::new(),
        app_dirs: vec!["/".to_owned()],
        deny_egress: false,
        auto_detect: false,
    });
    assert!(bad_root.is_err(), "root `/` app_dir must be rejected");

    let bad_newline = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Detect,
        backend_binaries: vec!["/usr/bin/node\n- evil".to_owned()],
        app_dirs: Vec::new(),
        deny_egress: false,
        auto_detect: false,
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

fn sandbox_options(rw: &[&Path], exec: &[&Path]) -> BackendSandboxOptions {
    BackendSandboxOptions {
        ro_paths: Vec::new(),
        rw_paths: rw.iter().map(|p| p.to_path_buf()).collect(),
        exec_dirs: exec.iter().map(|p| p.to_path_buf()).collect(),
        include_default_sys: false,
        strict: true,
        command: vec!["/usr/bin/env".to_owned()],
    }
}

/// Landlock grants a right on a file if any rule on the way up from it does. So the plan is W^X only
/// if no executable entry is, contains, or lies inside a writable path.
fn assert_no_writable_path_is_executable(plan: &BackendSandboxPlan) {
    let real = |p: &PathBuf| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
    for rw in plan.rw_paths.iter().map(real) {
        for exec in plan.exec_paths.iter().map(real) {
            assert!(
                !rw.starts_with(&exec) && !exec.starts_with(&rw),
                "`{}` is writable and executable through the rule on `{}`", rw.display(), exec.display()
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn backend_sandbox_keeps_writable_directories_below_an_exec_dir_non_executable() {
    let dir = TempDir::new().expect("tempdir");
    let app = std::fs::canonicalize(dir.path()).expect("canonical").join("app");
    let (bin, state, uploads) = (app.join("bin"), app.join("var"), app.join("var/uploads"));
    for d in [&bin, &uploads, &state.join("tools")] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    std::fs::write(app.join("server"), "#!/bin/sh\n").expect("write server");
    std::os::unix::fs::symlink(&uploads, app.join("current")).expect("symlink inside app");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).expect("mkdir");
    std::os::unix::fs::symlink(&outside, app.join("shared")).expect("symlink out of app");
    let link = dir.path().join("uploads-link");
    std::os::unix::fs::symlink(&uploads, &link).expect("symlink outside app");

    for rw in [&uploads, &link] {
        let plan = build_backend_sandbox_plan(&sandbox_options(&[rw], &[&app])).expect("plan");
        assert_no_writable_path_is_executable(&plan);
        assert_eq!(plan.rw_paths, std::slice::from_ref(rw), "the writable path is kept as the operator wrote it");
        let mut exec = plan.exec_paths.clone();
        exec.sort();
        assert_eq!(exec, [bin.clone(), app.join("server"), state.join("tools")]);
        assert_eq!(plan.ro_paths, std::slice::from_ref(&app), "everything else below the directory stays readable");
    }

    // Two writable paths, one of them a single file, and an unrelated directory that stays whole.
    let plan = build_backend_sandbox_plan(&sandbox_options(
        &[&uploads, &app.join("server")],
        &[&app, Path::new("/usr/bin")],
    ))
    .expect("plan");
    assert_no_writable_path_is_executable(&plan);
    assert!(plan.exec_paths.contains(&bin) && plan.exec_paths.contains(&PathBuf::from("/usr/bin")));

    // The operator asked for both: an executable directory inside a writable one cannot be W^X.
    let nested = build_backend_sandbox_plan(&sandbox_options(&[&app], &[&bin]));
    assert!(nested.is_err_and(|e| e.to_string().contains("--exec-dir")), "bin inside a --rw directory");
    let same = build_backend_sandbox_plan(&sandbox_options(&[&app], &[&app])).expect("same directory");
    assert!(same.exec_paths.is_empty(), "--rw wins: {:?}", same.exec_paths);
}

/// A service user may pass through a directory it cannot list. The backend must still start, and what
/// it can execute there has to be named.
#[cfg(unix)]
#[test]
fn backend_sandbox_starts_below_a_directory_it_cannot_list() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let app = std::fs::canonicalize(dir.path()).expect("canonical").join("app");
    let (bin, uploads) = (app.join("bin"), app.join("uploads"));
    for d in [&bin, &uploads] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o311)).expect("chmod");
    let plans = [vec![dir.path()], vec![dir.path(), &bin]]
        .map(|exec| build_backend_sandbox_plan(&sandbox_options(&[&uploads], &exec)));
    let root = std::fs::read_dir(&app).is_ok();
    std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let [unnamed, named] = plans.map(|plan| plan.expect("plan"));
    assert_no_writable_path_is_executable(&unnamed);
    assert_no_writable_path_is_executable(&named);
    assert_eq!(unnamed.exec_paths.contains(&bin), root, "{:?}", unnamed.exec_paths);
    assert!(named.exec_paths.contains(&bin), "{:?}", named.exec_paths);
}

#[cfg(unix)]
#[test]
fn backend_sandbox_default_system_directories_never_cover_a_writable_path() {
    // `/bin` may be a symlink into `/usr`: the rule then belongs to the target directory.
    for rw in ["/usr", "/usr/bin", "/usr/lib"] {
        let mut opts = sandbox_options(&[Path::new(rw)], &[]);
        opts.include_default_sys = true;
        let plan = build_backend_sandbox_plan(&opts).expect("plan");
        assert_no_writable_path_is_executable(&plan);
    }
}

#[cfg(unix)]
#[test]
fn backend_sandbox_lets_backends_write_to_dev_null() {
    let mut opts = sandbox_options(&[], &[]);
    opts.include_default_sys = true;
    let plan = build_backend_sandbox_plan(&opts).expect("plan");
    for device in ["/dev/null", "/dev/zero"].map(PathBuf::from) {
        assert!(plan.rw_paths.contains(&device), "{} must be writable", device.display());
        assert!(!plan.ro_paths.contains(&device) && !plan.exec_paths.contains(&device));
    }
    assert!(plan.ro_paths.contains(&PathBuf::from("/dev/urandom")));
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

fn kprobe_section<'a>(yaml: &'a str, call: &str) -> &'a str {
    let needle = format!("    - call: \"{call}\"");
    let start = yaml
        .find(&needle)
        .unwrap_or_else(|| panic!("missing kprobe `{call}` in YAML:\n{yaml}"));
    let rest = &yaml[start + needle.len()..];
    match rest.find("\n    - call: \"") {
        Some(end) => &yaml[start..start + needle.len() + end],
        None => &yaml[start..],
    }
}

#[test]
fn tetragon_anti_rce_enforce_protects_php_fpm_master_and_never_sigkills_memfd_create() {
    let enforce_yaml = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Enforce,
        backend_binaries: vec!["/usr/sbin/php-fpm8.4".to_owned()],
        app_dirs: Vec::new(),
        deny_egress: false,
        auto_detect: false,
    })
    .expect("render enforce policy");

    // 1. Fileless ELF execution and symlinked shells/interpreters MUST remain hard-killed in enforce mode:
    //    Tetragon `linux_binprm` clears `path` on MNT_INTERNAL memfd inodes, so real fileless
    //    `execve("/proc/self/fd/N")` / `fexecve(fd)` MUST be hard-killed via `sys_execve` + `sys_execveat`.
    let bprm = kprobe_section(&enforce_yaml, "security_bprm_check");
    assert!(bprm.contains("\"/memfd:\""), "security_bprm_check must catch /memfd: exec");
    assert!(bprm.contains("\"/python3.13\""), "security_bprm_check must catch symlink-resolved /usr/bin/python3.13");
    assert!(bprm.contains("\"/nc.openbsd\""), "security_bprm_check must catch symlink-resolved /usr/bin/nc.openbsd");
    assert!(bprm.contains("action: Sigkill"), "security_bprm_check must enforce Sigkill");

    let execve = kprobe_section(&enforce_yaml, "sys_execve");
    assert!(execve.contains("\"/proc/\"") && execve.contains("\"/dev/fd/\""), "sys_execve must catch /proc/ & /dev/fd/ fileless exec:\n{execve}");
    assert!(execve.contains("action: Sigkill"), "sys_execve fileless exec must Sigkill:\n{execve}");

    let execveat = kprobe_section(&enforce_yaml, "sys_execveat");
    assert!(execveat.contains("\"CAP_SYS_ADMIN\""), "sys_execveat must exclude CAP_SYS_ADMIN masters:\n{execveat}");
    assert!(execveat.contains("action: Sigkill"), "sys_execveat fileless exec must Sigkill:\n{execveat}");

    let default_detect = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Detect,
        backend_binaries: Vec::new(),
        app_dirs: Vec::new(),
        deny_egress: false,
        auto_detect: false,
    })
    .expect("render default detect");
    assert!(default_detect.contains("\"/usr/sbin/php-fpm\""), "default backends must include unversioned /usr/sbin/php-fpm");

    // 6. Doctor kernel helper detects Linux 5.10 legacy bpf_generic_kprobe_v53 vs Linux 6.1+.
    assert_eq!(
        haldir_cli::doctor_cmd::linux_kernel_supports_tetragon_match_binaries("5.10.0-35-amd64"),
        Some(false)
    );
    assert_eq!(
        haldir_cli::doctor_cmd::linux_kernel_supports_tetragon_match_binaries("6.1.0-0.deb11.52-amd64"),
        Some(true)
    );
    assert_eq!(
        haldir_cli::doctor_cmd::linux_kernel_supports_tetragon_match_binaries("6.12.22-amd64"),
        Some(true)
    );

    // 2. sys_memfd_create MUST NOT Sigkill (PHP 8.4 OPcache/JIT, Node/V8, JVM call memfd_create legitimately)
    //    and must exclude CAP_SYS_ADMIN masters so startup never causes workload-drop false positives.
    let memfd = kprobe_section(&enforce_yaml, "sys_memfd_create");
    assert!(
        !memfd.contains("action: Sigkill"),
        "sys_memfd_create must remain audit-only even in enforce mode:\n{memfd}"
    );
    assert!(
        memfd.contains("matchCapabilities:") && memfd.contains("operator: \"NotIn\"") && memfd.contains("\"CAP_SYS_ADMIN\""),
        "sys_memfd_create must exclude privileged master startup (CAP_SYS_ADMIN):\n{memfd}"
    );

    // 3. sys_ptrace MUST exclude CAP_SYS_PTRACE so php-fpm master slowlog tracing never gets SIGKILLed,
    //    while unprivileged workers (www-data, CapEff=0) attempting ptrace injection still get Sigkill.
    let ptrace = kprobe_section(&enforce_yaml, "sys_ptrace");
    assert!(
        ptrace.contains("matchCapabilities:") && ptrace.contains("operator: \"NotIn\"") && ptrace.contains("\"CAP_SYS_PTRACE\""),
        "sys_ptrace must exclude privileged masters holding CAP_SYS_PTRACE:\n{ptrace}"
    );
    assert!(ptrace.contains("action: Sigkill"), "unprivileged worker ptrace must still Sigkill");

    // 4. sys_setuid(0) MUST exclude CAP_SETUID masters while killing unprivileged worker privesc.
    let setuid = kprobe_section(&enforce_yaml, "sys_setuid");
    assert!(
        setuid.contains("matchCapabilities:") && setuid.contains("operator: \"NotIn\"") && setuid.contains("\"CAP_SETUID\""),
        "sys_setuid must exclude privileged masters holding CAP_SETUID:\n{setuid}"
    );
    assert!(setuid.contains("action: Sigkill"), "unprivileged worker setuid(0) must still Sigkill");

    // 5. Shipped static detect policy must stay in sync with capability filters.
    let static_yaml = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/tetragon/haldir-anti-rce-privesc.yaml"),
    )
    .expect("read deploy/tetragon/haldir-anti-rce-privesc.yaml");
    assert!(kprobe_section(&static_yaml, "sys_memfd_create").contains("\"CAP_SYS_ADMIN\""));
    assert!(kprobe_section(&static_yaml, "sys_ptrace").contains("\"CAP_SYS_PTRACE\""));
    assert!(kprobe_section(&static_yaml, "sys_setuid").contains("\"CAP_SETUID\""));
    assert!(
        static_yaml.contains("jspawnhelper"),
        "shipped deploy policy must cover OpenJDK jspawnhelper"
    );
}

#[test]
fn tetragon_anti_rce_closes_openjdk_jspawnhelper_bypass_and_auto_detects_real_runtimes() {
    use haldir_cli::tetragon_detect::{detect_runtime_binaries_from, expand_java_spawn_helpers};

    // 1. Explicit JVM binary MUST automatically pair its sibling `../lib/jspawnhelper` so
    //    OpenJDK ProcessBuilder("/bin/sh") / Log4Shell / Spring4Shell cannot bypass `bin/java`.
    let java_yaml = render_anti_rce_policy(&AntiRcePolicyOptions {
        mode: TetragonPolicyMode::Enforce,
        backend_binaries: vec!["/usr/lib/jvm/java-21-openjdk-amd64/bin/java".to_owned()],
        app_dirs: Vec::new(),
        deny_egress: false,
        auto_detect: false,
    })
    .expect("render java enforce policy");
    let bprm = kprobe_section(&java_yaml, "security_bprm_check");
    assert!(
        bprm.contains("\"/usr/lib/jvm/java-21-openjdk-amd64/bin/java\""),
        "expected java binary in bprm selector:\n{bprm}"
    );
    assert!(
        bprm.contains("\"/usr/lib/jvm/java-21-openjdk-amd64/lib/jspawnhelper\""),
        "OpenJDK jspawnhelper MUST be paired alongside bin/java to close ProcessBuilder RCE bypass:\n{bprm}"
    );

    // Works for any custom JDK distribution path (Temurin, Corretto, GraalVM, Alpine).
    let mut custom_jvms = vec!["/opt/temurin-21/bin/java".to_owned()];
    expand_java_spawn_helpers(&mut custom_jvms);
    assert!(custom_jvms.contains(&"/opt/temurin-21/lib/jspawnhelper".to_owned()));

    // 2. Real fake `/proc` + symlink root discovery (zero mocks — real temp filesystem + symlinks):
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path().join("root");
    let proc_dir = dir.path().join("proc");
    let jvm_bin = root.join("usr/lib/jvm/java-21-openjdk-amd64/bin/java");
    let jvm_helper = root.join("usr/lib/jvm/java-21-openjdk-amd64/lib/jspawnhelper");
    let ruby_bin = root.join("usr/bin/ruby3.3");
    let py_bin = root.join("usr/bin/python3.13");
    let php_bin = root.join("usr/sbin/php-fpm8.4");
    for p in [&jvm_bin, &jvm_helper, &ruby_bin, &py_bin, &php_bin] {
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, b"elf").expect("write bin");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&jvm_bin, root.join("usr/bin/java")).expect("sym java");
        std::os::unix::fs::symlink(&ruby_bin, root.join("usr/bin/ruby")).expect("sym ruby");
        // Live /proc entries:
        // PID 101: Gunicorn web worker running python3.13 -> MUST land in unprivileged_binaries!
        let p101 = proc_dir.join("101");
        std::fs::create_dir_all(&p101).expect("p101");
        std::os::unix::fs::symlink(&py_bin, p101.join("exe")).expect("p101 exe");
        std::fs::write(p101.join("cmdline"), b"/usr/bin/python3\0/usr/bin/gunicorn\0app:app\0").expect("cmd");
        // PID 102: Root OS unattended-upgrades running python3.13 -> MUST NOT trigger bare python unless web worker!
        let p102 = proc_dir.join("102");
        std::fs::create_dir_all(&p102).expect("p102");
        std::os::unix::fs::symlink(&py_bin, p102.join("exe")).expect("p102 exe");
        std::fs::write(p102.join("cmdline"), b"/usr/bin/python3\0/usr/bin/unattended-upgrade\0").expect("cmd");
        // PID 103: PHP-FPM 8.4 -> dedicated binary
        let p103 = proc_dir.join("103");
        std::fs::create_dir_all(&p103).expect("p103");
        std::os::unix::fs::symlink(&php_bin, p103.join("exe")).expect("p103 exe");
        std::fs::write(p103.join("cmdline"), b"php-fpm: pool www\0").expect("cmd");
    }

    let detected = detect_runtime_binaries_from(&proc_dir, &root);
    let expected_java = std::fs::canonicalize(&jvm_bin).expect("canon java").display().to_string();
    let expected_helper = std::fs::canonicalize(&jvm_helper).expect("canon helper").display().to_string();
    let expected_ruby = std::fs::canonicalize(&ruby_bin).expect("canon ruby").display().to_string();
    let expected_php = std::fs::canonicalize(&php_bin).expect("canon php").display().to_string();
    let expected_py = std::fs::canonicalize(&py_bin).expect("canon py").display().to_string();

    assert!(detected.binaries.contains(&expected_java), "missing resolved java: {:?}", detected);
    assert!(detected.binaries.contains(&expected_helper), "missing paired jspawnhelper: {:?}", detected);
    assert!(detected.binaries.contains(&expected_ruby), "missing resolved ruby3.3: {:?}", detected);
    assert!(detected.binaries.contains(&expected_php), "missing php-fpm8.4: {:?}", detected);
    assert!(
        !detected.binaries.contains(&expected_py),
        "shared python3.13 must NOT sit in privileged binaries (would risk root OS apt/unattended-upgrades): {:?}",
        detected
    );
    assert!(
        detected.unprivileged_binaries.contains(&expected_py),
        "gunicorn python3.13 MUST sit in unprivileged_binaries (CAP_SYS_ADMIN NotIn): {:?}",
        detected
    );

    // 3. Render with detected unprivileged Python -> security_bprm_check MUST gate python3.13 with CAP_SYS_ADMIN NotIn!
    let rendered = haldir_cli::tetragon_policy::render_anti_rce_policy_with_unprivileged(
        &AntiRcePolicyOptions {
            mode: TetragonPolicyMode::Enforce,
            backend_binaries: detected.binaries,
            app_dirs: vec!["/tmp/haldir-uploads".to_owned()],
            deny_egress: false,
            auto_detect: false,
        },
        &detected.unprivileged_binaries,
    )
    .expect("render with unprivileged python");
    let bprm_all = kprobe_section(&rendered, "security_bprm_check");
    assert!(bprm_all.contains(&expected_py), "missing unprivileged python in bprm:\n{bprm_all}");
    assert!(
        bprm_all.contains("\"CAP_SYS_ADMIN\""),
        "unprivileged python selector in security_bprm_check MUST exclude CAP_SYS_ADMIN root daemons:\n{bprm_all}"
    );
}

#[test]
fn bundled_deception_pack_covers_what_it_names() {
    let yaml = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/tetragon/haldir-kernel-deception.yaml"),
    )
    .expect("read deploy/tetragon/haldir-kernel-deception.yaml");
    let has = |section: &str, value: &str| section.lines().any(|line| line.trim() == format!("- \"{value}\""));

    // The kernel sees the file a link leads to: on Debian and Ubuntu `nc` is `nc.openbsd` or
    // `nc.traditional`, and `mysql` is `mariadb`.
    let exec = kprobe_section(&yaml, "security_bprm_check");
    for tool in ["/nc", "/nc.openbsd", "/nc.traditional", "/ncat", "/mysql", "/mariadb"] {
        assert!(has(exec, tool), "{tool} is not detected:\n{exec}");
    }

    let open = kprobe_section(&yaml, "security_file_open");
    let claim = yaml.lines().find(|line| line.contains("Credential harvesting reads")).expect("header line");
    let claimed: Vec<&str> = claim.split('`').filter(|part| part.starts_with('/')).collect();
    assert!(!claimed.is_empty(), "{claim}");
    for path in claimed {
        assert!(has(open, path), "the header names {path}, but no selector does:\n{open}");
    }
}
