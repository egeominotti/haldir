//! Keys that only one reader of a decoy is given. When one of them is used, it is known who took it.

use std::net::{IpAddr, Ipv6Addr};

use super::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE, aws_canary_id,
};
use crate::actor::canonical_ip;

/// The keys that all decoys hold for one reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderKeys {
    pub aws_key_id: String,
    pub aws_secret: String,
    pub bearer: String,
    pub api_key: String,
}

impl ReaderKeys {
    /// They follow from the node secret and the address, so nothing has to be stored for them.
    pub fn of(engine: &CanaryEngine, node_secret: &[u8; 32], reader: IpAddr) -> Self {
        Self::with_ids(engine, reader_key_ids(node_secret, reader))
    }

    /// Those in the encrypted copy of the database.
    pub fn of_the_archive(engine: &CanaryEngine, node_secret: &[u8; 32]) -> Self {
        Self::with_ids(engine, archive_key_ids(node_secret))
    }

    fn with_ids(engine: &CanaryEngine, [aws, bearer, api_key]: [CanaryId; 3]) -> Self {
        let aws = engine.mint_aws_keypair(aws);
        Self {
            aws_key_id: aws.token,
            aws_secret: aws.secret.unwrap_or_default(),
            bearer: engine.mint_stateless(CanaryKind::BearerToken, bearer, DEFAULT_HTTP_BEARER_SCOPE),
            api_key: engine.mint_stateless(CanaryKind::ApiKey, api_key, DEFAULT_HTTP_API_KEY_SCOPE),
        }
    }
}

/// Some of the three keys of a reader.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeySet(u8);

impl KeySet {
    pub const NONE: Self = Self(0);
    pub const BEARER: Self = Self(0b010);

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub fn and(self, others: Self) -> Self {
        Self(self.0 | others.0)
    }

    #[must_use]
    pub fn without(self, others: Self) -> Self {
        Self(self.0 & !others.0)
    }

    /// The numbers of these keys, out of what [`reader_key_ids`] gives.
    pub fn ids(self, all: [CanaryId; 3]) -> Vec<CanaryId> {
        all.into_iter().enumerate().filter(|(at, _)| self.0 & (1 << at) != 0).map(|(_, id)| id).collect()
    }

    /// The key that an attacker can do the most with.
    pub fn first(self) -> Option<CanaryKind> {
        [CanaryKind::AwsAccessKey, CanaryKind::BearerToken, CanaryKind::ApiKey].into_iter().enumerate().find(|(at, _)| self.0 & (1 << at) != 0).map(|(_, kind)| kind)
    }
}

impl ReaderKeys {
    /// Which of these keys a text shows. Each half of the AWS key counts, for both lead to it.
    pub fn shown_in(&self, text: &str) -> KeySet {
        let has = |key: &str| !key.is_empty() && text.contains(key);
        let shown = [has(&self.aws_key_id) || has(&self.aws_secret), has(&self.bearer), has(&self.api_key)];
        KeySet(shown.iter().enumerate().fold(0, |set, (at, shown)| set | u8::from(*shown) << at))
    }
}

/// Ids of the AWS key, the bearer token and the API key of a reader.
pub fn reader_key_ids(node_secret: &[u8; 32], reader: IpAddr) -> [CanaryId; 3] {
    key_ids(node_secret, &reader_bytes(reader))
}

/// Ids of the keys that are in the encrypted copy of the database. Whoever uses one has opened it.
pub fn archive_key_ids(node_secret: &[u8; 32]) -> [CanaryId; 3] {
    key_ids(node_secret, b"sealed archive")
}

fn key_ids(node_secret: &[u8; 32], reader: &[u8]) -> [CanaryId; 3] {
    let id = |name: &[u8]| {
        let digest = blake3::Hasher::new_keyed(node_secret).update(b"reader key\0").update(name).update(reader).finalize();
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest.as_bytes()[..8]);
        CanaryId(id)
    };
    [aws_canary_id(node_secret, reader), id(b"bearer\0"), id(b"api key\0")]
}

/// What tells one reader from another. One visitor with IPv6 has a whole /64 and can take another address of it for each request.
pub fn reader_bytes(reader: IpAddr) -> [u8; 16] {
    match canonical_ip(reader) {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).octets(),
    }
}
