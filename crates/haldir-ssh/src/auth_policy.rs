use std::fmt;

use haldir_core::{SshConfig, derive_ssh_default_credentials};

pub(crate) const MAX_AUTH_TRIES: u32 = 6;
const MAX_USERNAME_LEN: usize = 32;
const MAX_PASSWORD_LEN: usize = 64;

/// Strict credential and public-key authentication policy for the SSH honeypot.
///
/// Enforces exact constant-time `(username, password)` matching against either explicit
/// operator-configured `accepted_credentials` or the 2 deterministic node-pinned default
/// credentials (max 1 password per username), and rejects non-canary public keys by default
/// to match OpenSSH behavior and defeat HoneypotBuster probes.
pub(crate) struct SshAuthPolicy {
    credentials: Vec<(String, String)>,
    allow_any_publickey: bool,
}

impl fmt::Debug for SshAuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshAuthPolicy")
            .field("credential_count", &self.credentials.len())
            .field("allow_any_publickey", &self.allow_any_publickey)
            .finish()
    }
}

impl SshAuthPolicy {
    pub(crate) fn from_config(cfg: &SshConfig, node_secret: &[u8; 32]) -> Self {
        let credentials = if !cfg.accepted_credentials.is_empty() {
            cfg.accepted_credentials
                .iter()
                .filter_map(|entry| {
                    let (user, pass) = entry.split_once(':')?;
                    if is_valid_unix_username(user) && is_valid_password(pass) {
                        Some((user.to_owned(), pass.to_owned()))
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            derive_ssh_default_credentials(node_secret)
                .into_iter()
                .collect()
        };

        Self {
            credentials,
            allow_any_publickey: cfg.allow_any_publickey,
        }
    }

    /// The names one can log in with. Those of the default passwords belong to the node.
    pub(crate) fn accounts(&self) -> Vec<String> {
        self.credentials.iter().map(|(user, _)| user.clone()).collect()
    }

    /// Constant-time exact match across all configured `(user, password)` pairs without early exit.
    pub(crate) fn is_accepted_password(&self, user: &str, password: &str) -> bool {
        if !is_valid_unix_username(user) || !is_valid_password(password) {
            return false;
        }
        let mut matched = 0u8;
        for (expected_user, expected_pass) in &self.credentials {
            let user_eq = ct_eq_bytes(user.as_bytes(), expected_user.as_bytes());
            let pass_eq = ct_eq_bytes(password.as_bytes(), expected_pass.as_bytes());
            matched |= user_eq & pass_eq;
        }
        std::hint::black_box(matched) == 1
    }

    /// Returns `false` by default (`allow_any_publickey == false`), matching real OpenSSH
    /// servers that reject unknown keys. Only returns `true` when explicitly enabled and
    /// `user` is a valid Unix username.
    pub(crate) fn is_accepted_non_canary_pubkey(&self, user: &str) -> bool {
        self.allow_any_publickey && is_valid_unix_username(user)
    }
}

pub(crate) fn is_valid_unix_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USERNAME_LEN
        && !matches!(user, "." | "..")
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_password(password: &str) -> bool {
    !password.is_empty()
        && password.len() <= MAX_PASSWORD_LEN
        && !password.bytes().any(|b| b.is_ascii_control())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> u8 {
    let mut diff = u8::from(a.len() != b.len());
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    u8::from(std::hint::black_box(diff) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_pins_only_two_node_credentials_and_rejects_pubkeys() {
        let secret = [0x5Au8; 32];
        let defaults = derive_ssh_default_credentials(&secret);
        let policy = SshAuthPolicy::from_config(&SshConfig::default(), &secret);

        assert!(policy.is_accepted_password(&defaults[0].0, &defaults[0].1));
        assert!(policy.is_accepted_password(&defaults[1].0, &defaults[1].1));

        // Common HoneypotBuster probes and alternate passwords for `root` must fail.
        for bad in [
            "asdfjkl;randomgarbage",
            "password",
            "123456",
            "qwerty",
            "banana",
            "wrongpass",
            "",
            "root\n",
        ] {
            assert!(
                !policy.is_accepted_password("root", bad),
                "unexpectedly accepted root:{bad:?}"
            );
        }

        // Another realistic root weak password (not the node-pinned one) must be rejected.
        let other_root_pw = if defaults[0].1 == "toor" {
            "admin123"
        } else {
            "toor"
        };
        assert!(!policy.is_accepted_password("root", other_root_pw));

        // Never accept `"haldir"` or malformed usernames.
        assert!(!policy.is_accepted_password("haldir", &defaults[0].1));
        assert!(!policy.is_accepted_password("haldir", &defaults[1].1));
        assert!(!policy.is_accepted_password("root; id", &defaults[0].1));
        assert!(!policy.is_accepted_password(".", &defaults[0].1));
        assert!(!policy.is_accepted_password("..", &defaults[0].1));

        // Non-canary pubkeys are rejected by default.
        assert!(!policy.is_accepted_non_canary_pubkey("root"));
        assert!(!policy.is_accepted_non_canary_pubkey("deploy"));

        // Debug representation must not leak raw passwords.
        let debug_str = format!("{policy:?}");
        assert!(!debug_str.contains(&defaults[0].1));
        assert!(!debug_str.contains(&defaults[1].1));
    }

    #[test]
    fn explicit_credentials_and_optional_pubkey_override() {
        let secret = [0x33u8; 32];
        let defaults = derive_ssh_default_credentials(&secret);
        let cfg = SshConfig {
            accepted_credentials: vec![
                "ops-admin.1:s3cr:t!".to_owned(),
                "deploy:pw".to_owned(),
            ],
            allow_any_publickey: true,
            ..SshConfig::default()
        };

        let policy = SshAuthPolicy::from_config(&cfg, &secret);
        assert!(policy.is_accepted_password("ops-admin.1", "s3cr:t!"));
        assert!(policy.is_accepted_password("deploy", "pw"));
        assert!(!policy.is_accepted_password(&defaults[0].0, &defaults[0].1));
        assert!(!policy.is_accepted_password("deploy", "wrong"));

        assert!(policy.is_accepted_non_canary_pubkey("deploy"));
        assert!(policy.is_accepted_non_canary_pubkey("ops-admin.1"));
        assert!(!policy.is_accepted_non_canary_pubkey(""));
        assert!(!policy.is_accepted_non_canary_pubkey("."));
        assert!(!policy.is_accepted_non_canary_pubkey(".."));
        assert!(!policy.is_accepted_non_canary_pubkey("root; id"));
        assert!(!policy.is_accepted_non_canary_pubkey(&"a".repeat(33)));
    }
}
