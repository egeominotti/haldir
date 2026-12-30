//! The copy of the invented database, encrypted the way that `openssl enc -aes-256-cbc -pbkdf2` does it. Whoever took it has to
//! try PINs, and one PIN costs them 10,000 rounds of a hash.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{AES_256, EncryptionContext, PaddedBlockEncryptingKey, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2::{PBKDF2_HMAC_SHA256, derive};
use axum::body::Bytes;
use haldir_core::decoys::{Archive, archive_made, archive_name, archive_pin, archive_text};
use haldir_core::{CanaryEngine, Company, Moment, ReaderKeys, Story};

/// What `openssl` uses if nobody tells it another number.
const ROUNDS: NonZeroU32 = NonZeroU32::MIN.saturating_add(9_999);

pub(crate) struct SealedArchive {
    pub(crate) name: String,
    pub(crate) made: Moment,
    pub(crate) bytes: Bytes,
}

impl SealedArchive {
    /// `None` if the cipher fails, which it does not do for keys and texts of this size.
    pub(crate) fn seal(company: &Company, engine: &CanaryEngine, node_secret: &[u8; 32], origin: &str, now_ms: u64) -> Option<Self> {
        let made = archive_made(company, now_ms);
        let keys = ReaderKeys::of_the_archive(engine, node_secret);
        let text = archive_text(&Story { company, keys: &keys, now_ms: made.secs() * 1_000, origin });
        let name = archive_name(company, made);
        let salt: [u8; 8] = company.bytes(&format!("archive salt {name}"), 8).try_into().ok()?;
        let bytes = encrypt(text.as_str().as_bytes(), archive_pin(company).as_bytes(), salt)?;
        Some(Self { name, made, bytes: Bytes::from(bytes) })
    }

    pub(crate) fn about(&self) -> Archive<'_> {
        Archive { name: &self.name, len: self.bytes.len(), made: self.made }
    }
}

fn encrypt(text: &[u8], pin: &[u8], salt: [u8; 8]) -> Option<Vec<u8>> {
    let mut key_and_iv = [0u8; 48];
    derive(PBKDF2_HMAC_SHA256, ROUNDS, &salt, pin, &mut key_and_iv);
    let (key, iv) = key_and_iv.split_at(32);
    let iv: [u8; 16] = iv.try_into().ok()?;
    let key = PaddedBlockEncryptingKey::cbc_pkcs7(UnboundCipherKey::new(&AES_256, key).ok()?).ok()?;
    let mut sealed = text.to_vec();
    key.less_safe_encrypt(&mut sealed, EncryptionContext::Iv128(FixedLength::from(iv))).ok()?;
    Some([b"Salted__".as_slice(), &salt, &sealed].concat())
}

#[cfg(test)]
mod tests {
    use super::encrypt;

    /// `printf 'a planted database\n' | openssl enc -aes-256-cbc -pbkdf2 -S 0102030405060708 -pass pass:004211`, with the
    /// first 16 bytes that older versions of `openssl` leave out if the salt is given.
    #[test]
    fn openssl_opens_it() {
        let sealed = encrypt(b"a planted database\n", b"004211", [1, 2, 3, 4, 5, 6, 7, 8]).expect("sealed");
        let hex: String = sealed.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "53616c7465645f5f0102030405060708dba385ac0d6e6e84936921163e0f6914f7cb0ab0fea92e21ae80f92f97ab242c");
    }
}
