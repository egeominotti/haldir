use std::fmt;
use std::fs;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fips204::ml_dsa_65::{self, PK_LEN, PrivateKey, PublicKey, SIG_LEN, SK_LEN};
use fips204::traits::{SerDes, Signer, Verifier};
use subtle::ConstantTimeEq;

use crate::EnforceError;

/// Domain-separation context bound into Haldir `ML-DSA-65` webhook signatures.
pub const ML_DSA_65_CONTEXT: &[u8] = b"haldir-webhook-v1";
/// Domain-separation context bound into Haldir `ML-DSA-65` peer-to-peer sync signatures.
pub const ML_DSA_65_PEER_CONTEXT: &[u8] = b"haldir-peer-sync-v1";
/// Exact serialized byte length of a NIST FIPS 204 `ML-DSA-65` public key (`1952` bytes).
pub const ML_DSA_65_PK_LEN: usize = PK_LEN;
const ML_DSA_65_HEADER_PREFIX: &str = "ml-dsa-65=";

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
        self.sign_with_context(msg, ML_DSA_65_CONTEXT)
    }

    /// Signs `msg` using NIST FIPS 204 `ML-DSA-65` with an explicit domain-separation `context`.
    pub fn sign_with_context(&self, msg: &[u8], context: &[u8]) -> Result<[u8; SIG_LEN], EnforceError> {
        self.secret_key
            .try_sign(msg, context)
            .map_err(|err| EnforceError::PqSignature(err.to_owned()))
    }
}

/// Verifies a FIPS 204 `ML-DSA-65` signature created with [`PqSigningKeyPair::sign`].
///
/// Returns `false` if any input length is invalid, key decoding fails, or verification fails.
pub fn verify_ml_dsa_65(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_ml_dsa_65_with_context(pk, msg, sig, ML_DSA_65_CONTEXT)
}

/// Verifies a FIPS 204 `ML-DSA-65` signature with an explicit domain-separation `context`.
pub fn verify_ml_dsa_65_with_context(pk: &[u8], msg: &[u8], sig: &[u8], context: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    let Ok(public_key) = PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    public_key.verify(msg, &sig_arr, context)
}

/// Builds the canonical `v2\n<ts_secs>\n<method>\n<path>\n<body>` signing payload shared by
/// `v2` HMAC-SHA256 and NIST FIPS 204 `ML-DSA-65` peer-sync authentication.
pub fn build_peer_v2_signing_payload(ts_secs: u64, method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let ts_str = ts_secs.to_string();
    let mut payload = Vec::with_capacity(6 + ts_str.len() + method.len() + path.len() + body.len());
    payload.extend_from_slice(b"v2\n");
    payload.extend_from_slice(ts_str.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(method.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(path.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(body);
    payload
}

/// Formats `X-Haldir-Signature-ML-DSA-65` (`ml-dsa-65=<base64>`) over a canonical peer payload.
pub fn compute_peer_ml_dsa_65_header(
    keypair: &PqSigningKeyPair,
    signing_payload: &[u8],
) -> Result<String, EnforceError> {
    let sig = keypair.sign_with_context(signing_payload, ML_DSA_65_PEER_CONTEXT)?;
    Ok(format!("{ML_DSA_65_HEADER_PREFIX}{}", STANDARD.encode(sig)))
}

/// Verifies `X-Haldir-Signature-ML-DSA-65` (`ml-dsa-65=<base64>`) against any configured
/// trusted peer FIPS 204 `ML-DSA-65` public key (`1952` bytes each).
pub fn verify_peer_ml_dsa_65_header(
    verify_keys: &[Vec<u8>],
    signing_payload: &[u8],
    header_value: &str,
) -> bool {
    let Some(b64) = header_value.trim().strip_prefix(ML_DSA_65_HEADER_PREFIX) else {
        return false;
    };
    let Ok(sig_bytes) = STANDARD.decode(b64.trim().as_bytes()) else {
        return false;
    };
    if sig_bytes.len() != SIG_LEN {
        return false;
    }
    verify_keys
        .iter()
        .any(|pk| verify_ml_dsa_65_with_context(pk, signing_payload, &sig_bytes, ML_DSA_65_PEER_CONTEXT))
}

/// Loads and validates one or more serialized `1952`-byte FIPS 204 `ML-DSA-65` peer public keys.
pub fn load_ml_dsa_65_verify_keys(paths: &[String]) -> Result<Vec<Vec<u8>>, EnforceError> {
    let mut keys = Vec::with_capacity(paths.len());
    for raw in paths {
        let path = raw.trim();
        let bytes = fs::read(path).map_err(|err| {
            EnforceError::PqSignature(format!("failed to read ML-DSA-65 public key `{path}`: {err}"))
        })?;
        let pk_arr: [u8; PK_LEN] = bytes.as_slice().try_into().map_err(|_| {
            EnforceError::PqSignature(format!(
                "invalid ML-DSA-65 public key `{path}`: expected {PK_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        let _ = PublicKey::try_from_bytes(pk_arr).map_err(|err| {
            EnforceError::PqSignature(format!("corrupt ML-DSA-65 public key `{path}`: {err}"))
        })?;
        keys.push(bytes);
    }
    Ok(keys)
}
