//! The private key that lies in the home folder of the fake machine.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::tarpit::PassiveOnlySanitizer;

fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// A private key file with `comment`. It follows from `nonce`, and no public key belongs to it.
pub(super) fn openssh_private_key(nonce: &str, comment: &str) -> String {
    const KEY_TYPE: &[u8] = b"ssh-ed25519";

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
        push_ssh_string(&mut priv_block, comment.as_bytes());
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
