//! Whoever knows the source of Haldir must not see that a token is one of its own.

use std::collections::BTreeSet;

use haldir_core::{CanaryEngine, CanaryId, CanaryKind, KeyRing};

fn engine(n: u8) -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, [n; 32], Vec::new()), Vec::new())
}

fn id(n: u64) -> CanaryId { CanaryId(n.to_be_bytes()) }

/// The version of the key is 1 on nearly every node, and stood at the begin of every token.
#[test]
fn no_place_of_a_token_tells_that_it_is_one() {
    for tokens in [
        // One token of each of many nodes, with an id that says nothing.
        (0..=255).map(|n| engine(n).mint_stateless(CanaryKind::Route, id(1), "http:route")).collect::<Vec<_>>(),
        // Many tokens of one node.
        (0..256).map(|n| engine(7).mint_stateless(CanaryKind::Route, id(n), "http:route")).collect(),
    ] {
        for place in 0..34 {
            let signs: BTreeSet<u8> = tokens.iter().map(|token| token.as_bytes()[place]).collect();
            // 256 draws of 64 signs leave out one or two of them.
            assert!(signs.len() > 50, "place {place} has only {signs:?}");
        }
        assert_eq!(tokens.iter().collect::<BTreeSet<_>>().len(), 256);
    }
}

/// The id is the same in all tokens of a visitor, and tokens that share a part can be told to belong together.
#[test]
fn tokens_of_one_id_have_nothing_in_common() {
    let engine = engine(7);
    let tokens = [("a", CanaryKind::BearerToken), ("b", CanaryKind::BearerToken), ("a", CanaryKind::ApiKey)].map(|(scope, kind)| engine.mint_stateless(kind, id(5), scope));
    for (one, other) in [(0, 1), (0, 2), (1, 2)] {
        let same = tokens[one].bytes().zip(tokens[other].bytes()).filter(|(a, b)| a == b).count();
        assert!(same < 6, "{} and {}", tokens[one], tokens[other]);
    }
}

#[test]
fn a_token_is_known_again_with_its_id_and_nothing_else_is() {
    let node = engine(7);
    for n in 0..2_000 {
        let token = node.mint_stateless(CanaryKind::BearerToken, id(n), "scope");
        assert_eq!(node.verify_stateless(CanaryKind::BearerToken, &token, "scope"), Some(id(n)));
        assert_eq!(node.verify_stateless(CanaryKind::ApiKey, &token, "scope"), None);
        assert_eq!(node.verify_stateless(CanaryKind::BearerToken, &token, "other"), None);
        assert_eq!(engine(8).verify_stateless(CanaryKind::BearerToken, &token, "scope"), None);
    }
    // Every other sign in every place, also those that only change bits which carry nothing.
    let token = node.mint_stateless(CanaryKind::BearerToken, id(1), "scope");
    for place in 0..34 {
        for sign in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=. ".iter().filter(|&&sign| sign != token.as_bytes()[place]) {
            let mut changed = token.clone().into_bytes();
            changed[place] = *sign;
            let changed = String::from_utf8(changed).expect("ASCII");
            assert_eq!(node.verify_stateless(CanaryKind::BearerToken, &changed, "scope"), None, "{changed}");
        }
    }
}

/// Files with tokens of before 0.3.19 are out there, and saved pages hold their links. Both were minted by that version.
#[test]
fn tokens_of_the_old_form_still_count() {
    let (bearer, route) = ("AQECAwQFBgcI7M620m3iM4N2q981Aiveew", "Af7-_v7-_v7-7JEyyuSrsNkcvcNynGiLtA");
    let node = engine(7);
    assert_eq!(node.verify_stateless(CanaryKind::BearerToken, bearer, "http:bearer"), Some(CanaryId([1, 2, 3, 4, 5, 6, 7, 8])));
    assert_eq!(node.verify_stateless(CanaryKind::Route, route, "http:route"), Some(CanaryId([0xfe; 8])));
    assert_eq!(node.verify_stateless(CanaryKind::Route, bearer, "http:route"), None);
    assert_ne!(node.mint_stateless(CanaryKind::BearerToken, CanaryId([1, 2, 3, 4, 5, 6, 7, 8]), "http:bearer"), bearer);
    // Bits behind the end were not allowed then either.
    assert_eq!(node.verify_stateless(CanaryKind::BearerToken, "AQECAwQFBgcI7M620m3iM4N2q981Aiveex", "http:bearer"), None);
    // The key of then may have been replaced since.
    let turned = CanaryEngine::new(KeyRing::new(2, [9; 32], vec![(1, [7; 32])]), Vec::new());
    assert_eq!(turned.verify_stateless(CanaryKind::BearerToken, bearer, "http:bearer"), Some(CanaryId([1, 2, 3, 4, 5, 6, 7, 8])));
}

#[test]
fn tokens_of_a_key_that_was_replaced_count_as_long_as_it_is_in_the_ring() {
    let token = engine(7).mint_stateless(CanaryKind::Route, id(3), "http:route");
    let with = CanaryEngine::new(KeyRing::new(2, [9; 32], vec![(1, [7; 32])]), Vec::new());
    let without = CanaryEngine::new(KeyRing::new(2, [9; 32], Vec::new()), Vec::new());
    assert_eq!(with.verify_stateless(CanaryKind::Route, &token, "http:route"), Some(id(3)));
    assert_eq!(without.verify_stateless(CanaryKind::Route, &token, "http:route"), None);
    // The same secret under another number is another key.
    let renumbered = CanaryEngine::new(KeyRing::new(3, [7; 32], Vec::new()), Vec::new());
    assert_eq!(renumbered.verify_stateless(CanaryKind::Route, &token, "http:route"), None);
}

#[test]
fn a_hidden_author_is_known_again_behind_the_word_author_only() {
    let node = engine(7);
    let at = |node: &CanaryEngine, path: &str| node.scan_http_headers_and_uri(&haldir_core::normalize_path(path).expect("path"), None, &[]);
    let (one, other) = (node.mint_author(id(1)), node.mint_author(id(2)));
    assert!(one.len() == 32 && one != other && one.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f')), "{one}");
    for path in [format!("/author/{one}"), format!("/author/{one}/"), format!("/blog/author/{one}/page/2/"), format!("/author/{}/", one.to_uppercase())] {
        let found = at(&node, &path).expect(&path);
        assert_eq!((found.canary_id, found.kind, found.source.as_str()), (id(1), CanaryKind::Route, "path"));
    }
    let mut changed = one.clone();
    changed.replace_range(3..4, if one.as_bytes()[3] == b'a' { "b" } else { "a" });
    for path in [format!("/assets/{one}/"), format!("/author/{one}0/"), format!("/author/{}", &one[1..]), format!("/author/{changed}"), "/author/anna/".into(), "/author/zz23456789012345678901234567890z/".into()] {
        assert!(at(&node, &path).is_none(), "{path}");
    }
    assert!(at(&engine(8), &format!("/author/{one}/")).is_none());
    // After a change of the key the old names still count.
    let turned = CanaryEngine::new(KeyRing::new(2, [9; 32], vec![(1, [7; 32])]), Vec::new());
    assert!(at(&turned, &format!("/author/{one}/")).is_some());
}
