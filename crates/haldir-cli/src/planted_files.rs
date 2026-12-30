//! Text of the files that `haldir canary plant` writes. They speak of the invented company of the node, as all its decoys do.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use haldir_core::Company;
use sha2::{Digest, Sha256};

const SSH_ALGO: &[u8] = b"ssh-ed25519";

/// The keys in the files.
pub(crate) struct Planted<'a> {
    pub(crate) aws_key_id: &'a str,
    pub(crate) aws_secret: &'a str,
    pub(crate) api_key: &'a str,
    pub(crate) bearer: &'a str,
}

pub(crate) fn env_file(company: &Company, keys: &Planted<'_>) -> String {
    let service = company.service.to_ascii_uppercase();
    let head = company.choose("planted env head", ["# {} on *\n", "# *\n", "", "# copy from *, for {}\n"]).replace('*', &company.app.name).replace("{}", company.service);
    let token = company.choose("planted env token", ["API_TOKEN", "BEARER_TOKEN", "SERVICE_TOKEN", "ACCESS_TOKEN"]);
    format!(
        "{head}APP_ENV=production\nAWS_REGION={}\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\nS3_BUCKET={}\n{service}_API_KEY={}\n{service}_{token}={}\n",
        company.region, keys.aws_key_id, keys.aws_secret, company.bucket, keys.api_key, keys.bearer
    )
}

/// The password is a planted key too, so whoever tries it anywhere is known.
pub(crate) fn database_yml(company: &Company, keys: &Planted<'_>) -> String {
    // The same choice as in the decoys on the web.
    let (adapter, port) = if company.choose("database engine", [true, false]) { ("mysql2", 3306) } else { ("postgresql", 5432) };
    format!(
        "production:\n  adapter: {adapter}\n  host: {}\n  port: {port}\n  database: {}\n  username: {}\n  password: \"{}\"\n  redis_url: \"redis://:{}@{}:6379/0\"\n",
        company.fqdn(&company.db), company.database, company.db_user, keys.api_key, keys.bearer, company.fqdn(&company.cache)
    )
}

/// A public key that nobody has the private one of, and its fingerprint.
pub(crate) fn ssh_public_key(company: &Company, secret: &[u8; 32], dir: &str) -> (String, String) {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(b"haldir-canary-plant-ed25519-v1:");
    h.update(dir.as_bytes());
    let key_bytes = *h.finalize().as_bytes();
    let mut blob = Vec::with_capacity(4 + SSH_ALGO.len() + 4 + key_bytes.len());
    blob.extend_from_slice(&(SSH_ALGO.len() as u32).to_be_bytes());
    blob.extend_from_slice(SSH_ALGO);
    blob.extend_from_slice(&(key_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(&key_bytes);
    let line = format!("ssh-ed25519 {} {}@{}\n", STANDARD.encode(&blob), company.people[0].login, company.app.name);
    (line, format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob))))
}
