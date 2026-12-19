use std::fmt;

use fips204::ml_dsa_65::{self, PK_LEN, PrivateKey, PublicKey, SIG_LEN, SK_LEN};
use fips204::traits::{SerDes, Signer, Verifier};
use subtle::ConstantTimeEq;

use crate::EnforceError;

/// Domain-separation context bound into Haldir `ML-DSA-65` webhook signatures.
pub const ML_DSA_65_CONTEXT: &[u8] = b"haldir-webhook-v1";

/// NIST FIPS 204 `ML-DSA-65` signing keypair used to authenticate outbound enforcement webhooks.
pub struct PqSigningKeyPair {
    public_key_bytes: [u8; PK_LEN],
    secret_key: PrivateKey,
}

impl fmt::Debug for PqSigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSigningKeyPair")
            .field("public_key_len", &self.public_key_bytes.len())
            .field("ml_dsa_secret_key", &"<redacted>")
            .finish()
    }
}

impl PqSigningKeyPair {
    /// Generates a fresh `ML-DSA-65` keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, EnforceError> {
        let (public_key, secret_key) =
            ml_dsa_65::try_keygen().map_err(|err| EnforceError::PqSignature(err.to_owned()))?;
        Ok(Self {
            public_key_bytes: public_key.into_bytes(),
            secret_key,
        })
    }

    /// Reconstructs and validates a `ML-DSA-65` keypair from serialized byte slices.
    pub fn from_bytes(public_key: &[u8], secret_key: &[u8]) -> Result<Self, EnforceError> {
        let pk_arr: [u8; PK_LEN] = public_key.try_into().map_err(|_| {
            EnforceError::PqSignature(format!(
                "invalid ML-DSA-65 public key length: expected {PK_LEN}, got {}",
                public_key.len()
            ))
        })?;
        let sk_arr: [u8; SK_LEN] = secret_key.try_into().map_err(|_| {
            EnforceError::PqSignature(format!(
                "invalid ML-DSA-65 secret key length: expected {SK_LEN}, got {}",
                secret_key.len()
            ))
        })?;

        let pk = PublicKey::try_from_bytes(pk_arr)
            .map_err(|err| EnforceError::PqSignature(err.to_owned()))?;
        let sk = PrivateKey::try_from_bytes(sk_arr)
            .map_err(|err| EnforceError::PqSignature(err.to_owned()))?;
        let pk_bytes = pk.into_bytes();
        let derived_pk_bytes = sk.get_public_key().into_bytes();
        if !bool::from(derived_pk_bytes.ct_eq(&pk_bytes)) {
            return Err(EnforceError::PqSignature(
                "ML-DSA-65 public key does not match secret key".to_owned(),
            ));
        }

        Ok(Self {
            public_key_bytes: pk_bytes,
            secret_key: sk,
        })
    }

    /// Returns the serialized FIPS 204 `ML-DSA-65` public key bytes (`PK_LEN` = 1952).
    pub fn public_key_bytes(&self) -> [u8; PK_LEN] {
        self.public_key_bytes
    }

    /// Signs `msg` using `ML-DSA-65` with [`ML_DSA_65_CONTEXT`].
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; SIG_LEN], EnforceError> {
        self.secret_key
            .try_sign(msg, ML_DSA_65_CONTEXT)
            .map_err(|err| EnforceError::PqSignature(err.to_owned()))
    }
}

/// Verifies a FIPS 204 `ML-DSA-65` signature created with [`PqSigningKeyPair::sign`].
///
/// Returns `false` if any input length is invalid, key decoding fails, or verification fails.
pub fn verify_ml_dsa_65(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    let Ok(public_key) = PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    public_key.verify(msg, &sig_arr, ML_DSA_65_CONTEXT)
}
