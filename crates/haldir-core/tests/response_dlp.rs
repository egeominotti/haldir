use haldir_core::{
    ActorClass, ActorKey, AuditRecord, ContainmentState, HaldirConfig, KillChainLayer,
    KillChainStage, ResponseLeakKind, WafConfig, WafMode, classify_audit_event,
    inspect_response_leak,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn waf_config_response_dlp_defaults_are_safe_opt_in_and_bounded() {
    let cfg = WafConfig::default();
    assert!(!cfg.response_dlp_enabled, "response DLP must default to opt-in false");
    assert_eq!(cfg.response_dlp_mode, WafMode::Block);
    assert_eq!(cfg.response_dlp_max_bytes, 65_536);
    assert!(cfg.validate().is_ok());

    let mut oversized = cfg.clone();
    oversized.response_dlp_max_bytes = 262_145;
    assert!(
        oversized.validate().is_err(),
        "response_dlp_max_bytes > 262144 must be rejected"
    );

    let parsed = HaldirConfig::from_toml(
        r#"
[waf]
response_dlp_enabled = true
response_dlp_mode = "detect"
response_dlp_max_bytes = 32768
"#,
    )
    .expect("parse response_dlp config");
    assert!(parsed.waf.response_dlp_enabled);
    assert_eq!(parsed.waf.response_dlp_mode, WafMode::Detect);
    assert_eq!(parsed.waf.response_dlp_max_bytes, 32_768);
}

#[test]
fn detects_unix_passwd_and_shadow_leaks_without_prose_false_positives() {
    let passwd = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n";
    let f = inspect_response_leak(passwd).expect("must catch /etc/passwd");
    assert_eq!(f.kind, ResponseLeakKind::UnixPasswd);

    let shadow = b"root:$6$rounds=5000$saltsalt$abcdefghijklmnop1234567890:19000:0:99999:7:::\n";
    let f = inspect_response_leak(shadow).expect("must catch /etc/shadow");
    assert_eq!(f.kind, ResponseLeakKind::UnixShadow);

    // Tutorial/blog prose mentioning `root:x:0:0:` once without secondary passwd records must NOT trip.
    let blog_prose = b"<article><h1>Linux Users Explained</h1><p>The first entry in /etc/passwd looks like <code>root:x:0:0:</code> on most systems.</p></article>";
    assert_eq!(
        inspect_response_leak(blog_prose),
        None,
        "documentation prose mentioning root:x:0:0: must not false-positive"
    );
}

#[test]
fn detects_private_key_pem_blocks_even_when_truncated_but_ignores_inline_docs() {
    let rsa_pem = b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg0r2l3n4x5y6z7\n8a9b0c1d2e3f4g5h6i7j8k9l0m1n2o3p4q5r6s7t8u9v0w1x2y3z\n-----END RSA PRIVATE KEY-----\n";
    let f = inspect_response_leak(rsa_pem).expect("must catch RSA PEM key");
    assert_eq!(f.kind, ResponseLeakKind::PrivateKeyPem);

    let openssh_truncated = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
    let f = inspect_response_leak(openssh_truncated).expect("must catch truncated OpenSSH PEM");
    assert_eq!(f.kind, ResponseLeakKind::PrivateKeyPem);

    let docs = b"<p>Upload your certificate (never paste -----BEGIN PRIVATE KEY----- into public chat).</p>";
    assert_eq!(
        inspect_response_leak(docs),
        None,
        "inline security advice mentioning PEM header without key payload must not FP"
    );
}

#[test]
fn pem_placeholders_are_clean_but_never_shield_a_real_key() {
    const LINE: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
    let placeholder = "<textarea placeholder=\"-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\"></textarea>";
    for page in [
        placeholder.to_owned(),
        placeholder.replace("\\n", "&#10;"),
        "<pre>-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n(your key)\n-----END RSA PRIVATE KEY-----</pre>".to_owned(),
        // The material must lie inside the block, not after it.
        format!("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n{LINE}"),
    ] {
        assert_eq!(inspect_response_leak(page.as_bytes()), None, "{page}");
    }

    let key = format!("-----BEGIN PRIVATE KEY-----\n{LINE}\n{LINE}\n-----END PRIVATE KEY-----\n");
    for page in [
        format!("{placeholder}{key}"),
        format!("{placeholder}-----BEGIN PRIVATE KEY-----\n{LINE}"),
        format!("-----BEGIN PRIVATE KEY----- goes here: {key}"),
        serde_json::json!({ "key": key }).to_string(),
        serde_json::json!({ "log": serde_json::json!({ "key": key }).to_string() }).to_string(),
        // PHP's `json_encode` writes `/` as `\/`.
        "{\"key\":\"-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEI\\/abcdefghijklmnopqrst\\/uvwxyz0123456789ABCD\\n-----END PRIVATE KEY-----\"}".to_owned(),
        format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0A1B2C\n\n{LINE}\n-----END RSA PRIVATE KEY-----"),
        format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n{LINE}\n-----END PGP PRIVATE KEY BLOCK-----"),
    ] {
        assert_eq!(
            inspect_response_leak(page.as_bytes()).map(|f| f.kind),
            Some(ResponseLeakKind::PrivateKeyPem),
            "{page}"
        );
    }
}

#[test]
fn detects_wp_config_env_aws_and_dsn_secret_dumps() {
    let wp_config = b"<?php\ndefine( 'DB_NAME', 'prod_shop' );\ndefine( 'DB_USER', 'wp_admin' );\ndefine( 'DB_PASSWORD', 'S3cr3t!Pass99' );\ndefine( 'DB_HOST', '127.0.0.1' );\n";
    let f = inspect_response_leak(wp_config).expect("must catch wp-config.php leak");
    assert_eq!(f.kind, ResponseLeakKind::AppConfigSecret);

    let dotenv = b"APP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=supersecretdbpass\n";
    let f = inspect_response_leak(dotenv).expect("must catch .env leak");
    assert_eq!(f.kind, ResponseLeakKind::AppConfigSecret);

    let aws_secret = b"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
    let f = inspect_response_leak(aws_secret).expect("must catch AWS secret dump");
    assert_eq!(f.kind, ResponseLeakKind::AppConfigSecret);

    let app_key = b"APP_NAME=Shop\nAPP_KEY=base64:dGhpc2lzYTMyYnl0ZWxhcmF2ZWxhcHBrZXkxMjM0NTY=\n";
    let f = inspect_response_leak(app_key).expect("must catch Laravel APP_KEY leak");
    assert_eq!(f.kind, ResponseLeakKind::AppConfigSecret);
}

#[test]
fn detects_proc_environ_and_rce_id_command_output() {
    let environ = b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\0HOME=/var/www\0USER=www-data\0";
    let f = inspect_response_leak(environ).expect("must catch /proc/self/environ dump");
    assert_eq!(f.kind, ResponseLeakKind::ProcEnviron);

    let rce_id = b"<html><body>result: uid=33(www-data) gid=33(www-data) groups=33(www-data)</body></html>";
    let f = inspect_response_leak(rce_id).expect("must catch verbatim `id` command RCE output");
    assert_eq!(f.kind, ResponseLeakKind::CommandOutput);

    let rce_root = b"uid=0(root) gid=0(root) groups=0(root)\n";
    let f = inspect_response_leak(rce_root).expect("must catch root `id` RCE output");
    assert_eq!(f.kind, ResponseLeakKind::CommandOutput);
}

#[test]
fn zero_false_positives_on_benign_ecommerce_html_json_and_binary() {
    let cases: &[&[u8]] = &[
        b"",
        b"<!DOCTYPE html><html lang=\"it\"><head><title>Cappotti Donna | DM Luxury</title></head><body><div class=\"product\" data-uid=\"33\" data-gid=\"12\">Prezzo 299,00 EUR</div></body></html>",
        br#"{"id":123,"name":"Giacca Aquascutum","sku":"AQ-991","price":"340.00","stock_status":"instock","categories":[{"id":12,"name":"Capispalla"}]}"#,
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00",
        b"body { font-family: sans-serif; color: #111; } /* uid=100 */",
    ];
    for (idx, body) in cases.iter().enumerate() {
        assert_eq!(
            inspect_response_leak(body),
            None,
            "benign payload #{idx} triggered false positive"
        );
    }
}

#[test]
fn correlator_classifies_response_dlp_as_credential_harvest() {
    let rec = AuditRecord {
        timestamp_ms: 1_700_000_000_000,
        actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: None,
        decision: "block".to_owned(),
        shadow_mode: false,
        reason: "response_dlp:unix_passwd:etc_passwd_records".to_owned(),
    };
    assert_eq!(
        classify_audit_event(&rec),
        (KillChainLayer::ZeroRuleWaf, KillChainStage::CredentialHarvest)
    );
}

/// One sign alone is a page about the subject, several together are the file itself.
#[test]
fn a_leak_needs_all_its_signs_up_to_their_longest_form() {
    let leaks = |body: &str| inspect_response_leak(format!("{body}\n                ").as_bytes()).is_some();
    for (body, leak) in [
        ("x\0PATH=/bin\0y", false),
        ("x\0PATH=/bin\0USER=www", true),
        ("define('DB_PASSWORD', 'x');", false),
        ("DB_PASSWORD and DB_USER and DB_HOST", false),
        ("define('DB_PASSWORD', 'x'); define('AUTH_KEY', 'y');", true),
        ("DB_PASSWORD=s3cret", false),
        ("DB_HOST=db", false),
        ("DB_HOST=db\nDB_PASSWORD=s3cret", true),
        ("DB_USER=u\nDB_PASSWORD=s3cret", true),
        ("DB_USERNAME=u\nDB_PASSWORD=s3cret", true),
        ("DB_DATABASE=d\nDB_PASSWORD=s3cret", true),
        ("DATABASE_URL=sqlite\nDB_PASSWORD=s3cret", true),
        ("DATABASE_URL=postgres://u:s3cret@db/shop", true),
        ("REDIS_URL=redis://:s3cret@cache", true),
        ("DATABASE_URL=postgres://db:5432/shop", false),
        ("DATABASE_URL=postgres://user@db/shop", false),
        ("DATABASE_URL=postgres://u:abc@db/shop", false),
        ("uid=1234567890(a) gid=1(b)", true),
        ("uid=12345678901(a) gid=1(b)", false),
        ("uid=1(a)", false),
    ] {
        assert_eq!(leaks(body), leak, "{body:?}");
    }
    let named = |len: usize| format!("uid=1({}) gid=1(b)", "a".repeat(len));
    assert!(leaks(&named(32)) && !leaks(&named(33)) && !leaks(&named(0)));
}
