pub(crate) const MAX_AUTH_TRIES: u32 = 6;
const MAX_USERNAME_LEN: usize = 32;
const MAX_PLAUSIBLE_PASSWORD_LEN: usize = 16;
const MAX_SHORT_DICT_PASSWORD_LEN: usize = 10;

const PLAUSIBLE_USERNAMES: &[&str] = &[
    "root",
    "admin",
    "administrator",
    "ubuntu",
    "debian",
    "ec2-user",
    "deploy",
    "devops",
    "ops",
    "postgres",
    "mysql",
    "redis",
    "git",
    "www-data",
    "user",
    "test",
    "guest",
    "support",
    "service",
    "backup",
    "oracle",
    "centos",
    "alpine",
    "pi",
    "vagrant",
    "ftp",
    "web",
    "app",
    "jenkins",
    "docker",
    "k8s",
    "haldir",
];

const PLAUSIBLE_USER_PREFIXES: &[&str] = &[
    "admin", "app", "backup", "ci", "db", "deploy", "dev", "ops", "prod", "service", "staging",
    "svc", "test", "user", "web",
];

const PLAUSIBLE_PASSWORDS: &[&str] = &[
    "admin",
    "admin123",
    "password",
    "password123",
    "passw0rd",
    "p@ssw0rd",
    "1234",
    "12345",
    "123456",
    "12345678",
    "123456789",
    "root",
    "root123",
    "toor",
    "ubuntu",
    "debian",
    "deploy",
    "qwerty",
    "qwerty123",
    "letmein",
    "letmein123",
    "welcome",
    "welcome1",
    "changeme",
    "staging",
    "prod",
    "devops",
    "secret",
    "pass",
    "pw",
    "test",
    "guest",
    "postgres",
    "mysql",
    "redis",
    "default",
    "oracle",
    "vagrant",
    "raspberry",
    "hunter2",
    "wrongpass",
    "anything",
];

/// Returns `true` when `user` matches a plausible Unix/service account name rather than
/// an invalid injection string or random honeypot-detector probe.
pub(crate) fn is_plausible_username(user: &str) -> bool {
    if user.is_empty()
        || user.len() > MAX_USERNAME_LEN
        || matches!(user, "." | "..")
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let lower = user.to_ascii_lowercase();
    if PLAUSIBLE_USERNAMES.contains(&lower.as_str()) {
        return true;
    }
    PLAUSIBLE_USER_PREFIXES.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .and_then(|rest| rest.as_bytes().first().copied())
            .is_some_and(|b| matches!(b, b'-' | b'_' | b'.') || b.is_ascii_digit())
    })
}

/// Returns `true` when `password` resembles a realistic weak/dictionary/user-derived
/// credential rather than high-entropy honeypot-detector garbage (e.g. HoneypotBuster).
pub(crate) fn is_plausible_password(user: &str, password: &str) -> bool {
    if password.is_empty()
        || password.len() > MAX_PLAUSIBLE_PASSWORD_LEN
        || password
            .bytes()
            .any(|b| b == b';' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let lower_pw = password.to_ascii_lowercase();
    if PLAUSIBLE_PASSWORDS.contains(&lower_pw.as_str()) {
        return true;
    }
    let lower_user = user.to_ascii_lowercase();
    if !lower_user.is_empty() {
        if lower_pw == lower_user {
            return true;
        }
        if let Some(suffix) = lower_pw.strip_prefix(&lower_user)
            && !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'!' | b'@' | b'#' | b'$' | b'_' | b'-'))
        {
            return true;
        }
    }
    is_short_dictionary_like(password)
}

pub(crate) fn is_plausible_ssh_login(user: &str, password: &str) -> bool {
    is_plausible_username(user) && is_plausible_password(user, password)
}

fn is_short_dictionary_like(password: &str) -> bool {
    if password.is_empty() || password.len() > MAX_SHORT_DICT_PASSWORD_LEN {
        return false;
    }
    let bytes = password.as_bytes();
    if bytes.iter().all(u8::is_ascii_digit) {
        return is_weak_numeric_pattern(bytes);
    }
    // Lowercase word with optional trailing digits (e.g. `pw`, `anything`, `deploy2026`);
    // rejects mixed-case/symbol/interleaved random strings (`x9K!mQ#2pL`, `k3m9p2x7q4`),
    // consonant-only gibberish (`qxjvkwmbpf`), and arbitrary long random digit tails.
    let mut alpha_len = 0usize;
    let mut has_vowel = false;
    let mut seen_digit = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            if seen_digit {
                return false;
            }
            alpha_len += 1;
            if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
                has_vowel = true;
            }
        } else if b.is_ascii_digit() {
            seen_digit = true;
        } else {
            return false;
        }
    }
    if alpha_len >= 4 && !has_vowel {
        return false;
    }
    is_weak_numeric_pattern(&bytes[alpha_len..])
}

fn is_weak_numeric_pattern(digits: &[u8]) -> bool {
    if digits.len() < 5 {
        return true;
    }
    if digits.iter().all(|&b| b == digits[0]) {
        return true;
    }
    let (pairs, rem2) = digits.as_chunks::<2>();
    if rem2.is_empty() && pairs.first().is_some_and(|first| pairs.iter().all(|c| c == first)) {
        return true;
    }
    let (triples, rem3) = digits.as_chunks::<3>();
    if rem3.is_empty() && triples.first().is_some_and(|first| triples.iter().all(|c| c == first)) {
        return true;
    }
    let asc = digits.windows(2).all(|w| w[1] == w[0] + 1)
        || (digits.ends_with(b"890")
            && digits[..digits.len() - 1]
                .windows(2)
                .all(|w| w[1] == w[0] + 1));
    let desc = digits.windows(2).all(|w| w[0] == w[1] + 1);
    asc || desc || is_plausible_date_digits(digits)
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    std::str::from_utf8(bytes).ok()?.parse::<u32>().ok()
}

fn is_plausible_date_digits(digits: &[u8]) -> bool {
    match digits.len() {
        6 => {
            let (Some(year), Some(month)) =
                (parse_ascii_u32(&digits[..4]), parse_ascii_u32(&digits[4..6]))
            else {
                return false;
            };
            (1970..=2035).contains(&year) && (1..=12).contains(&month)
        }
        8 => {
            let (Some(y), Some(m), Some(d)) = (
                parse_ascii_u32(&digits[..4]),
                parse_ascii_u32(&digits[4..6]),
                parse_ascii_u32(&digits[6..8]),
            ) else {
                return false;
            };
            if (1970..=2035).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                return true;
            }
            let (Some(p1), Some(p2), Some(year)) = (
                parse_ascii_u32(&digits[..2]),
                parse_ascii_u32(&digits[2..4]),
                parse_ascii_u32(&digits[4..8]),
            ) else {
                return false;
            };
            (1970..=2035).contains(&year)
                && (((1..=12).contains(&p1) && (1..=31).contains(&p2))
                    || ((1..=31).contains(&p1) && (1..=12).contains(&p2)))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_honeypotbuster_garbage_and_accepts_realistic_creds() {
        assert!(!is_plausible_ssh_login("root", "asdfjkl;randomgarbage"));
        assert!(!is_plausible_ssh_login("root", "x9K!mQ#2pL$vR7wZ9nB"));
        assert!(!is_plausible_ssh_login("root", "k3m9p2x7q4"));
        assert!(!is_plausible_ssh_login("root", "qxjvkwmbpf"));
        assert!(!is_plausible_ssh_login("root", "7391846205"));
        assert!(!is_plausible_ssh_login("root", "849271"));
        assert!(!is_plausible_ssh_login("root", "a73918462"));
        assert!(!is_plausible_ssh_login("root; id", "pw"));
        assert!(!is_plausible_ssh_login("nonexistent_hb_99", "password"));

        assert!(is_plausible_ssh_login("root", "password"));
        assert!(is_plausible_ssh_login("root", "admin123"));
        assert!(is_plausible_ssh_login("root", "123456"));
        assert!(is_plausible_ssh_login("root", "12345"));
        assert!(is_plausible_ssh_login("root", "12345678"));
        assert!(is_plausible_ssh_login("root", "000000"));
        assert!(is_plausible_ssh_login("root", "111111"));
        assert!(is_plausible_ssh_login("root", "654321"));
        assert!(is_plausible_ssh_login("root", "987654"));
        assert!(is_plausible_ssh_login("root", "2026"));
        assert!(is_plausible_ssh_login("root", "20260101"));
        assert!(is_plausible_ssh_login("root", "wrongpass"));
        assert!(is_plausible_ssh_login("root", "ubuntu"));
        assert!(is_plausible_ssh_login("root", "deploy2026"));
        assert!(is_plausible_ssh_login("deploy", "deploy2026"));
        assert!(is_plausible_ssh_login("root", "hunter2"));
        assert!(is_plausible_ssh_login("root", "toor"));
        assert!(is_plausible_ssh_login("root", "root123!"));
        assert!(is_plausible_ssh_login("deploy", "pw"));
        assert!(is_plausible_ssh_login("deploy", "anything"));
        assert!(is_plausible_ssh_login("ops-admin.1", "secret"));
        assert!(is_plausible_ssh_login("ubuntu", "password123"));
    }
}
