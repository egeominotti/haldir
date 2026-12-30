//! What sshd of the version in the banner offers. The lists and their order are those of
//! `myproposal.h` and `servconf.c` in openssh-portable at the tags V_9_6_P1 to V_10_7_P1. A scanner
//! compares them with the banner, so another list gives the honeypot away.
//!
//! Two groups of names are missing. `russh` has no UMAC. The Diffie-Hellman groups, which OpenSSH
//! offered until 9.9, cost the server up to 0.3 s of CPU time for a connection that has not logged in.

use std::borrow::Cow;

use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
use russh::{Preferred, cipher, compression, kex, mac};

/// For 9.6 to 9.8.
const KEX_9_6: &[kex::Name] = &[
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];
/// 9.9 added ML-KEM, behind the older method.
const KEX_9_9: &[kex::Name] = &[
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];
const KEX_10_0: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];
const KEX_10_7: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

const CIPHERS_9_6: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
];
const CIPHERS_10_0: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
];

const MACS: &[mac::Name] = &[
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA1_ETM,
    mac::HMAC_SHA256,
    mac::HMAC_SHA512,
    mac::HMAC_SHA1,
];

/// In the order in which sshd loads its keys.
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
    Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
    Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
    Algorithm::Ed25519,
];

/// Compression begins after the login only.
const COMPRESSION: &[compression::Name] = &[compression::NONE, compression::ZLIB_LEGACY];

/// The offer that fits the version which `banner` names. A banner of something else, or of a version
/// nobody looked up here, gets the methods of today with those that resist quantum computers first.
pub fn build_ssh_preferred(banner: &str) -> Preferred {
    let (kex, cipher) = match openssh_version(banner) {
        Some((9, 6..=8)) => (KEX_9_6, CIPHERS_9_6),
        Some((9, 9)) => (KEX_9_9, CIPHERS_9_6),
        Some((10, 0..=6)) => (KEX_10_0, CIPHERS_10_0),
        Some((10, _)) => (KEX_10_7, CIPHERS_10_0),
        _ => return of_no_version(),
    };
    Preferred {
        kex: Cow::Borrowed(kex),
        key: Cow::Borrowed(HOST_KEYS),
        cipher: Cow::Borrowed(cipher),
        mac: Cow::Borrowed(MACS),
        compression: Cow::Borrowed(COMPRESSION),
        ..Preferred::default()
    }
}

fn of_no_version() -> Preferred {
    let defaults = Preferred::default();
    let mut kex = vec![
        kex::MLKEM768X25519_SHA256,
        kex::SNTRUP761X25519_SHA512_OPENSSH,
        kex::SNTRUP761X25519_SHA512,
        kex::CURVE25519,
    ];
    let others: Vec<kex::Name> = defaults.kex.iter().filter(|name| !kex.contains(name)).copied().collect();
    kex.extend(others);
    Preferred { kex: Cow::Owned(kex), ..defaults }
}

/// `9` and `6` of `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`.
fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let (_, version) = banner.split_once("OpenSSH_")?;
    let (major, rest) = version.split_once('.')?;
    let minor = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version_of_a_banner() {
        for (banner, version) in [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", Some((9, 6))),
            ("SSH-2.0-OpenSSH_10.0p2 Debian-7", Some((10, 0))),
            ("SSH-2.0-OpenSSH_9.9", Some((9, 9))),
            ("SSH-2.0-OpenSSH_for_Windows_9.5", None),
            ("SSH-2.0-dropbear_2024.86", None),
            ("SSH-2.0-OpenSSH_", None),
            ("", None),
        ] {
            assert_eq!(openssh_version(banner), version, "{banner}");
        }
    }

    #[test]
    fn a_banner_of_no_known_version_keeps_ml_kem_first() {
        for banner in ["SSH-2.0-dropbear_2024.86", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", "SSH-2.0-OpenSSH_11.0"] {
            let offer = build_ssh_preferred(banner);
            assert_eq!(offer.kex.first(), Some(&kex::MLKEM768X25519_SHA256), "{banner}");
            assert!(offer.kex.contains(&kex::CURVE25519), "{banner}");
        }
    }
}
