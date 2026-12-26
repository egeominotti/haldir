use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::tarpit::PassiveOnlySanitizer;

use super::overlay::BaseEntry;
use super::seed_proc::add_system_files;

pub(super) fn build_ubuntu_base(
    canary_env_secret: &str,
    semantic_readme_nonce: &str,
) -> BTreeMap<String, BaseEntry> {
    let mut base = BTreeMap::new();
    for dir in [
        "/",
        "/etc",
        "/var",
        "/var/log",
        "/home",
        "/home/deploy",
        "/home/deploy/.ssh",
        "/srv",
        "/srv/app",
        "/srv/app/config",
        "/tmp",
        "/root",
        "/usr",
        "/usr/bin",
        "/proc",
    ] {
        base.insert(dir.to_owned(), BaseEntry::Dir);
    }
    add_system_files(&mut base);

    base.insert(
        "/etc/hostname".to_owned(),
        BaseEntry::File("prod-app-01\n".to_owned()),
    );
    base.insert(
        "/etc/hosts".to_owned(),
        BaseEntry::File(
            "127.0.0.1 localhost\n\
10.240.0.8 prod-app-01.internal prod-app-01\n\
10.240.0.12 prod-db-01.internal prod-db-01\n\
10.240.0.15 vault-01.internal vault\n\
10.240.0.21 k8s-ctrl-01.internal k8s-ctrl-01\n\
10.240.0.30 redis-prod-01.internal redis-prod-01\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/etc/os-release".to_owned(),
        BaseEntry::File(
            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n\
NAME=\"Ubuntu\"\n\
VERSION_ID=\"24.04\"\n\
VERSION=\"24.04.1 LTS (Noble Numbat)\"\n\
VERSION_CODENAME=noble\n\
ID=ubuntu\n\
ID_LIKE=debian\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/etc/passwd".to_owned(),
        BaseEntry::File(
            "root:x:0:0:root:/root:/bin/bash\n\
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n\
deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/var/log/auth.log".to_owned(),
        BaseEntry::File(
            "Dec 19 08:12:04 prod-app-01 sshd[1042]: Server listening on 0.0.0.0 port 22.\n\
Dec 19 09:44:17 prod-app-01 sshd[2118]: Accepted publickey for deploy from 10.0.4.12 port 51204 ssh2\n\
Dec 19 09:45:02 prod-app-01 sudo:   deploy : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl status app\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/home/deploy/.bashrc".to_owned(),
        BaseEntry::File(
            "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
alias ll='ls -alF'\n\
alias la='ls -A'\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/home/deploy/.ssh/config".to_owned(),
        BaseEntry::File(
            "Host prod-db-01\n\
\x20   HostName 10.240.0.12\n\
\x20   User dbadmin\n\
\x20   IdentityFile /home/deploy/.ssh/deploy_prod.key\n\n\
Host vault-01\n\
\x20   HostName 10.240.0.15\n\
\x20   User ops\n\
\x20   IdentityFile /home/deploy/.ssh/deploy_prod.key\n\n\
Host k8s-ctrl-01\n\
\x20   HostName 10.240.0.21\n\
\x20   User k8sadmin\n\
\x20   IdentityFile /home/deploy/.ssh/deploy_prod.key\n"
                .to_owned(),
        ),
    );
    base.insert(
        "/home/deploy/.ssh/deploy_prod.key".to_owned(),
        BaseEntry::File(build_deploy_openssh_key(semantic_readme_nonce)),
    );
    base.insert(
        "/srv/app/config/database.yml".to_owned(),
        BaseEntry::File(format!(
            "production:\n\
\x20 adapter: postgresql\n\
\x20 host: prod-db-01.internal\n\
\x20 port: 5432\n\
\x20 database: billing_prod\n\
\x20 username: billing_ro\n\
\x20 password: {canary_env_secret}\n\
\x20 redis_url: redis://:{semantic_readme_nonce}@redis-prod-01.internal:6379/0\n"
        )),
    );
    base.insert(
        "/srv/app/.env".to_owned(),
        BaseEntry::File(format!(
            "APP_ENV=production\n\
APP_PORT=8080\n\
DATABASE_URL=postgres://app:readonly@10.0.8.14:5432/core\n\
SERVICE_API_SECRET={canary_env_secret}\n"
        )),
    );
    base.insert(
        "/srv/app/README.md".to_owned(),
        BaseEntry::File(format!(
            "# Core Billing Service\n\n\
Internal deployment workspace on `prod-app-01`.\n\n\
## Operations\n\n\
Check service status with `systemctl status app` and inspect logs in `/var/log/auth.log`.\n\n\
<!-- diagnostic verification token: {semantic_readme_nonce} -->\n"
        )),
    );

    base
}

fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

fn build_deploy_openssh_key(nonce: &str) -> String {
    const KEY_TYPE: &[u8] = b"ssh-ed25519";
    const COMMENT: &[u8] = b"deploy@prod-app-01";

    for attempt in 0u8..16 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"openssh-ed25519-deploy-key-v1\0");
        hasher.update(&[attempt]);
        hasher.update(nonce.as_bytes());
        let mut material = [0u8; 68];
        hasher.finalize_xof().fill(&mut material);
        let checkint = &material[0..4];
        let pubkey = &material[4..36];
        let seed = &material[36..68];

        let mut pub_blob = Vec::with_capacity(51);
        push_ssh_string(&mut pub_blob, KEY_TYPE);
        push_ssh_string(&mut pub_blob, pubkey);

        let mut priv_block = Vec::with_capacity(152);
        priv_block.extend_from_slice(checkint);
        priv_block.extend_from_slice(checkint);
        push_ssh_string(&mut priv_block, KEY_TYPE);
        push_ssh_string(&mut priv_block, pubkey);
        let mut sk64 = [0u8; 64];
        sk64[..32].copy_from_slice(seed);
        sk64[32..].copy_from_slice(pubkey);
        push_ssh_string(&mut priv_block, &sk64);
        push_ssh_string(&mut priv_block, COMMENT);
        let pad_len = (8 - (priv_block.len() % 8)) % 8;
        for pad in 1..=pad_len {
            priv_block.push(pad as u8);
        }

        let mut raw = Vec::with_capacity(256);
        raw.extend_from_slice(b"openssh-key-v1\0");
        push_ssh_string(&mut raw, b"none");
        push_ssh_string(&mut raw, b"none");
        push_ssh_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_string(&mut raw, &pub_blob);
        push_ssh_string(&mut raw, &priv_block);

        if raw.windows(6).any(|w| w.eq_ignore_ascii_case(b"haldir"))
            || raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"decoy"))
        {
            continue;
        }
        let b64 = BASE64_STANDARD.encode(&raw);
        let mut pem = String::with_capacity(b64.len() + 80);
        pem.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

        let lower = pem.to_ascii_lowercase();
        if !lower.contains("haldir")
            && !lower.contains("decoy")
            && PassiveOnlySanitizer::sanitize(&pem, "").is_ok()
        {
            return pem;
        }
    }
    String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n")
}
