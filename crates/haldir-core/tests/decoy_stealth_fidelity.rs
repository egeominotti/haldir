use std::collections::HashSet;
use haldir_core::{Company, ExploitTrapKind, ReaderKeys, Story, render_exploit_decoy};

fn test_keys() -> ReaderKeys {
    ReaderKeys {
        aws_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        aws_secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        bearer: "hdr_test_bearer_token_0123456789abcdef".to_owned(),
        api_key: "hdr_api_test_key_0123456789abcdef".to_owned(),
    }
}

fn test_story<'a>(company: &'a Company, keys: &'a ReaderKeys) -> Story<'a> {
    Story {
        company,
        keys,
        now_ms: 1_798_850_000_000,
        origin: "https://shop.example.com",
    }
}

#[test]
fn git_subfiles_are_distinct_and_format_faithful_never_cloning_config() {
    let secret = [0x42u8; 32];
    let company = Company::of(&secret);
    let engine_unused = test_keys();
    let keys = engine_unused;
    let story = test_story(&company, &keys);

    let cfg = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/config", &story);
    let head = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/HEAD", &story);
    let logs = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/logs/HEAD", &story);
    let ref_branch = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/refs/heads/main", &story);
    let packed = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/packed-refs", &story);
    let packs = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/objects/info/packs", &story);
    let index = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/index", &story);
    let desc = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/description", &story);
    let exclude = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.git/info/exclude", &story);

    // None of the subfiles may fall back to `.git/config`
    for other in [&head, &logs, &ref_branch, &packed, &packs, &index, &desc, &exclude] {
        assert_ne!(other.body.as_str(), cfg.body.as_str());
    }

    // `.git/index` has real Git DIRC v2 binary magic + octet-stream content type
    assert_eq!(index.content_type, "application/octet-stream");
    assert!(index.body.as_str().as_bytes().starts_with(b"DIRC\x00\x00\x00\x02"));

    // `.git/refs/heads/<branch>` is a 40-char SHA-1 matching the tip commit in `.git/logs/HEAD`
    let tip = ref_branch.body.as_str().trim();
    assert_eq!(tip.len(), 40);
    assert!(tip.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(logs.body.as_str().contains(tip), "logs/HEAD must match tip commit {tip}");

    // `.git/packed-refs` & `.git/objects/info/packs` use authentic Git formats
    assert!(packed.body.as_str().starts_with("# pack-refs with:"));
    assert!(packed.body.as_str().contains(tip));
    assert!(packs.body.as_str().starts_with("P pack-"));
    assert!(packs.body.as_str().contains(".pack\n"));
    assert!(desc.body.as_str().contains("Unnamed repository"));
    assert!(exclude.body.as_str().contains("git ls-files"));
}

#[test]
fn env_variants_are_distinct_per_path_while_preserving_reader_canaries() {
    let secret = [0x42u8; 32];
    let company = Company::of(&secret);
    let keys = test_keys();
    let story = test_story(&company, &keys);

    let paths = ["/.env", "/.env.local", "/.env.production", "/.env.staging", "/.env.bak"];
    let mut seen = HashSet::new();
    for path in paths {
        let resp = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, path, &story);
        let text = resp.body.as_str().to_owned();
        assert!(text.contains(&keys.aws_key_id), "{path} must keep trackable AWS canary");
        assert!(seen.insert(text), "{path} collided byte-for-byte with another .env variant");
    }
}

#[test]
fn htpasswd_uses_standard_bcrypt_cost_10_not_weak_cost_05() {
    let secret = [0x42u8; 32];
    let company = Company::of(&secret);
    let keys = test_keys();
    let story = test_story(&company, &keys);

    let resp = render_exploit_decoy(ExploitTrapKind::SecretFileProbe, "/.htpasswd", &story);
    assert!(resp.body.as_str().contains("$2y$10$"));
    assert!(!resp.body.as_str().contains("$2y$05$"));
}
