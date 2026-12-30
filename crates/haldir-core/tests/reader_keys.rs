//! Keys that only one reader of a decoy is given, and how they are known again.

use std::collections::BTreeSet;
use std::net::IpAddr;

use base64::Engine as _;
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, Company, KeyRing, KeySet, ReaderKeys, normalize_path, reader_key_ids,
};

const NODE: [u8; 32] = [0x31; 32];

fn engine() -> CanaryEngine {
    let mut engine = CanaryEngine::new(KeyRing::new(1, [0x77; 32], Vec::new()), Vec::new());
    engine.set_aws_account(Company::of(&NODE).account);
    engine
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn found(engine: &CanaryEngine, path: &str, headers: &[(&str, String)]) -> Option<(CanaryKind, CanaryId)> {
    let (path, query) = path.split_once('?').map_or((path, None), |(path, query)| (path, Some(query)));
    let headers: Vec<_> = headers.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect();
    engine.scan_http_headers_and_uri(&normalize_path(path).unwrap(), query, &headers).map(|m| (m.kind, m.canary_id))
}

/// The number of the account, as `aws` tools and secret scanners read it out of a key.
fn account_in(key: &str) -> u64 {
    let bits = key.bytes().skip(4).fold(0u128, |bits, byte| {
        let digit = if byte.is_ascii_uppercase() { byte - b'A' } else { byte - b'2' + 26 };
        (bits << 5) | u128::from(digit)
    });
    ((bits >> 32) as u64 & 0x7fff_ffff_ff80) >> 7
}

#[test]
fn one_reader_always_gets_the_same_keys_and_nobody_else_does() {
    let engine = engine();
    let of = |address: &str| ReaderKeys::of(&engine, &NODE, ip(address));
    assert_eq!(of("203.0.113.7"), of("203.0.113.7"));
    assert_eq!(of("203.0.113.7"), of("::ffff:203.0.113.7"), "the same address in another notation");
    assert_eq!(of("2001:db8:1:2::9"), of("2001:db8:1:2:ffff::1"), "one visitor has a whole /64");
    let readers = ["203.0.113.7", "203.0.113.8", "2001:db8:1:2::9", "2001:db8:1:3::9"].map(of);
    let all: BTreeSet<_> =
        readers.iter().flat_map(|keys| [&keys.aws_key_id, &keys.aws_secret, &keys.bearer, &keys.api_key]).collect();
    assert_eq!(all.len(), 16);
    let other_node = ReaderKeys::of(&engine, &[0x32; 32], ip("203.0.113.7"));
    assert_ne!(other_node.bearer, readers[0].bearer);
}

#[test]
fn a_key_is_known_wherever_somebody_tries_it() {
    let engine = engine();
    let keys = ReaderKeys::of(&engine, &NODE, ip("198.51.100.20"));
    let [aws, bearer, api_key] = reader_key_ids(&NODE, ip("198.51.100.20"));
    let basic = |user: &str, password: &str| {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}")))
    };
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={}/20261230/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00",
        keys.aws_key_id
    );
    for (header, value, id) in [
        ("Authorization", format!("Bearer {}", keys.bearer), bearer),
        ("Authorization", format!("Bearer {}", keys.api_key), api_key),
        ("Authorization", format!("token {}", keys.bearer), bearer),
        ("Authorization", basic("admin", &keys.bearer), bearer),
        ("Authorization", basic(&keys.api_key, ""), api_key),
        ("Authorization", basic("deploy", &format!("{}\n", keys.api_key)), api_key),
        ("Authorization", sigv4, aws),
        ("X-Api-Key", keys.api_key.clone(), api_key),
        ("X-Api-Key", keys.bearer.clone(), bearer),
        ("X-Auth-Token", keys.bearer.clone(), bearer),
        ("Private-Token", keys.bearer.clone(), bearer),
        ("X-Vault-Token", keys.api_key.clone(), api_key),
        ("Cookie", format!("a=b; session={}", keys.bearer), bearer),
    ] {
        let hit = found(&engine, "/", &[(header, value.clone())]);
        assert_eq!(hit.map(|(_, found)| found), Some(id), "{header}: {value}");
    }
    for (query, id) in [
        (format!("access_token={}", keys.bearer), bearer),
        (format!("page=2&api_key={}", keys.api_key), api_key),
        (format!("X-Amz-Credential={}%2F20261230%2Fus-east-1%2Fs3%2Faws4_request", keys.aws_key_id), aws),
        (format!("X-Amz-Credential={}/20261230/us-east-1/s3/aws4_request", keys.aws_key_id), aws),
    ] {
        assert_eq!(found(&engine, &format!("/?{query}"), &[]).map(|(_, found)| found), Some(id), "{query}");
    }
}

#[test]
fn an_aws_key_names_the_account_that_stands_beside_it() {
    for node in 0..32u8 {
        let company = Company::of(&[node; 32]);
        let mut engine = CanaryEngine::new(KeyRing::new(1, [0x77; 32], Vec::new()), Vec::new());
        engine.set_aws_account(company.account);
        let keys = ReaderKeys::of(&engine, &[node; 32], ip("203.0.113.7"));
        assert_eq!(account_in(&keys.aws_key_id), company.account, "{}", keys.aws_key_id);
        assert_eq!((keys.aws_key_id.len(), keys.aws_secret.len()), (20, 40));
    }
}

#[test]
fn what_is_not_ours_stays_unknown() {
    let engine = engine();
    let sigv4 = |key: &str| vec![("Authorization", format!("AWS4-HMAC-SHA256 Credential={key}/20261230/eu-west-1/s3/aws4_request"))];
    for key in ["AKIAIOSFODNN7EXAMPLE", "AKIAZZZZZZZZZZZZZZZZ", "ASIAIOSFODNN7EXAMPLE", "AKIA"] {
        assert_eq!(found(&engine, "/", &sigv4(key)), None, "{key}");
    }
    let mut other_account = engine.clone();
    other_account.set_aws_account(123_456_789_012);
    let foreign = ReaderKeys::of(&other_account, &NODE, ip("203.0.113.7")).aws_key_id;
    assert_eq!(found(&engine, "/", &sigv4(&foreign)), None);
    for value in ["Basic", "Basic !!!!", "Basic YWRtaW46cGFzc3dvcmQ=", "Bearer x", "token", "Digest username=\"a\""] {
        assert_eq!(found(&engine, "/", &[("Authorization", value.to_owned())]), None, "{value}");
    }
    let long = format!("Basic {}", "QUFB".repeat(4_000));
    assert_eq!(found(&engine, "/", &[("Authorization", long)]), None);
}

#[test]
fn a_text_shows_only_the_keys_that_stand_in_it() {
    let engine = engine();
    let keys = ReaderKeys::of(&engine, &NODE, ip("198.51.100.20"));
    let ids = reader_key_ids(&NODE, ip("198.51.100.20"));
    let [aws, bearer, api_key] = ids;
    for (text, given, first) in [
        (String::new(), vec![], None),
        (format!("id={}", keys.aws_key_id), vec![aws], Some(CanaryKind::AwsAccessKey)),
        (keys.aws_secret.clone(), vec![aws], Some(CanaryKind::AwsAccessKey)),
        (format!("{} {}", keys.api_key, keys.bearer), vec![bearer, api_key], Some(CanaryKind::BearerToken)),
        (keys.api_key[1..].to_owned(), vec![], None),
    ] {
        let shown = keys.shown_in(&text);
        assert_eq!((shown.ids(ids), shown.first(), shown.is_empty()), (given.clone(), first, given.is_empty()), "{text}");
    }
    let both = keys.shown_in(&keys.aws_secret).and(keys.shown_in(&keys.api_key));
    assert_eq!(both.without(keys.shown_in(&keys.api_key)), keys.shown_in(&keys.aws_key_id));
    assert!(both.without(both).is_empty() && both.without(KeySet::BEARER) == both);
    assert_eq!(keys.shown_in(&keys.bearer), KeySet::BEARER);
    assert_eq!(both.ids(ids), [aws, api_key]);
}
