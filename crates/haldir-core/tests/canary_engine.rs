use proptest::prelude::*;

use haldir_core::canary::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing,
    RegisteredCanary,
};
use haldir_core::canonical::normalize_path;

fn secret(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (idx, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(idx as u8).wrapping_mul(37);
    }
    out
}

fn is_valid_aws_akia(key: &str) -> bool {
    key.len() == 20
        && key.starts_with("AKIA")
        && key
            .bytes()
            .skip(4)
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

#[test]
fn test_stateless_mint_and_verify_with_key_rotation() {
    let id = CanaryId([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    let v1 = secret(1);
    let v2 = secret(2);
    let wrong_v1 = secret(99);

    let engine_v1 = CanaryEngine::new(KeyRing::new(1, v1, Vec::new()), Vec::new());
    let token_v1 = engine_v1.mint_stateless(CanaryKind::BearerToken, id, "tenant-a");

    assert_eq!(token_v1.len(), 34);
    assert_eq!(
        engine_v1.verify_stateless(CanaryKind::BearerToken, &token_v1, "tenant-a"),
        Some(id)
    );
    // Domain separation: wrong kind or wrong scope must fail.
    assert_eq!(
        engine_v1.verify_stateless(CanaryKind::Route, &token_v1, "tenant-a"),
        None
    );
    assert_eq!(
        engine_v1.verify_stateless(CanaryKind::BearerToken, &token_v1, "tenant-b"),
        None
    );

    // Rotate active key to v2 while retaining v1 in previous.
    let engine_v2 = CanaryEngine::new(KeyRing::new(2, v2, vec![(1, v1)]), Vec::new());
    assert_eq!(
        engine_v2.verify_stateless(CanaryKind::BearerToken, &token_v1, "tenant-a"),
        Some(id)
    );

    let token_v2 = engine_v2.mint_stateless(CanaryKind::BearerToken, id, "tenant-a");
    assert_eq!(
        engine_v2.verify_stateless(CanaryKind::BearerToken, &token_v2, "tenant-a"),
        Some(id)
    );

    // Unknown version (v2 on v1-only keyring) returns None.
    assert_eq!(
        engine_v1.verify_stateless(CanaryKind::BearerToken, &token_v2, "tenant-a"),
        None
    );

    // Dropped old version returns None.
    let engine_v2_only = CanaryEngine::new(KeyRing::new(2, v2, Vec::new()), Vec::new());
    assert_eq!(
        engine_v2_only.verify_stateless(CanaryKind::BearerToken, &token_v1, "tenant-a"),
        None
    );

    // Wrong secret for same version returns None.
    let engine_wrong_v1 = CanaryEngine::new(KeyRing::new(1, wrong_v1, Vec::new()), Vec::new());
    assert_eq!(
        engine_wrong_v1.verify_stateless(CanaryKind::BearerToken, &token_v1, "tenant-a"),
        None
    );
}

#[test]
fn test_stateless_single_bit_tamper_rejected() {
    let id = CanaryId([0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40]);
    let engine = CanaryEngine::new(KeyRing::new(1, secret(7), Vec::new()), Vec::new());
    let token = engine.mint_stateless(CanaryKind::SemanticNonce, id, DEFAULT_HTTP_SEMANTIC_SCOPE);
    assert_eq!(
        engine.verify_stateless(CanaryKind::SemanticNonce, &token, DEFAULT_HTTP_SEMANTIC_SCOPE),
        Some(id)
    );

    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let original = token.as_bytes();
    for pos in 0..original.len() {
        for &replacement in alphabet {
            if replacement == original[pos] {
                continue;
            }
            let mut mutated = original.to_vec();
            mutated[pos] = replacement;
            let mutated_str = std::str::from_utf8(&mutated).unwrap();
            assert_eq!(
                engine.verify_stateless(
                    CanaryKind::SemanticNonce,
                    mutated_str,
                    DEFAULT_HTTP_SEMANTIC_SCOPE
                ),
                None,
                "tampered token at pos {pos} unexpectedly verified"
            );
        }
    }

    // Truncation and extension must also fail.
    assert_eq!(
        engine.verify_stateless(
            CanaryKind::SemanticNonce,
            &token[..token.len() - 1],
            DEFAULT_HTTP_SEMANTIC_SCOPE
        ),
        None
    );
    let extended = format!("{token}A");
    assert_eq!(
        engine.verify_stateless(
            CanaryKind::SemanticNonce,
            &extended,
            DEFAULT_HTTP_SEMANTIC_SCOPE
        ),
        None
    );
}

#[test]
fn test_aws_akia_key_format_and_sigv4_header_detection() {
    let id_a = CanaryId([1, 2, 3, 4, 5, 6, 7, 8]);
    let id_b = CanaryId([8, 7, 6, 5, 4, 3, 2, 1]);
    let mut engine = CanaryEngine::new(KeyRing::new(3, secret(11), Vec::new()), Vec::new());

    let aws_a = engine.mint_aws_keypair(id_a);
    let aws_a_repeat = engine.mint_aws_keypair(id_a);
    let aws_b = engine.mint_aws_keypair(id_b);

    assert_eq!(aws_a, aws_a_repeat);
    assert_ne!(aws_a.token, aws_b.token);
    assert_eq!(aws_a.id, id_a);
    assert_eq!(aws_a.kind, CanaryKind::AwsAccessKey);
    assert!(!aws_a.revoked);
    assert!(
        is_valid_aws_akia(&aws_a.token),
        "unexpected AKIA format: {}",
        aws_a.token
    );
    let aws_secret = aws_a.secret.as_deref().expect("AWS canary must have secret");
    assert_eq!(aws_secret.len(), 40);
    assert!(
        aws_secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    );

    engine.register_static(aws_a.clone());

    let root = normalize_path("/s3/bucket").unwrap();
    let headers = vec![(
        "Authorization".to_owned(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=0123456789abcdef",
            aws_a.token
        ),
    )];
    let matched = engine
        .scan_http_headers_and_uri(&root, None, &headers)
        .expect("SigV4 canary should match");
    assert_eq!(matched.canary_id, id_a);
    assert_eq!(matched.kind, CanaryKind::AwsAccessKey);

    // Case-insensitive header name and reordered Credential field.
    let headers_reordered = vec![(
        "authorization".to_owned(),
        format!(
            "aws4-hmac-sha256 SignedHeaders=host, Credential={}/20261219/eu-west-1/sts/aws4_request, Signature=abcdef",
            aws_a.token
        ),
    )];
    let matched_reordered = engine
        .scan_http_headers_and_uri(&root, None, &headers_reordered)
        .expect("reordered SigV4 canary should match");
    assert_eq!(matched_reordered.canary_id, id_a);

    // Unregistered AKIA key must not match.
    let unknown_headers = vec![(
        "Authorization".to_owned(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00",
            aws_b.token
        ),
    )];
    assert_eq!(
        engine.scan_http_headers_and_uri(&root, None, &unknown_headers),
        None
    );
}

#[test]
fn test_revoked_static_canary_no_longer_trips() {
    let aws_id = CanaryId([10, 0, 0, 0, 0, 0, 0, 1]);
    let ssh_id = CanaryId([10, 0, 0, 0, 0, 0, 0, 2]);
    let bearer_id = CanaryId([10, 0, 0, 0, 0, 0, 0, 3]);
    let route_id = CanaryId([10, 0, 0, 0, 0, 0, 0, 4]);
    let missing_id = CanaryId([99, 99, 99, 99, 99, 99, 99, 99]);

    let mut engine = CanaryEngine::new(KeyRing::new(1, secret(19), Vec::new()), Vec::new());
    let aws = engine.mint_aws_keypair(aws_id);
    let ssh_fp = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
    let static_bearer = "sk_live_static_canary_token_123456";
    let static_route = "/_internal/ops/export-keys";

    engine.register_static(aws.clone());
    engine.register_static(RegisteredCanary {
        id: ssh_id,
        kind: CanaryKind::SshPubKey,
        token: ssh_fp.to_owned(),
        secret: None,
        scope: "ssh".to_owned(),
        revoked: false,
        created_at_ms: 1_700_000_000_000,
    });
    engine.register_static(RegisteredCanary {
        id: bearer_id,
        kind: CanaryKind::BearerToken,
        token: static_bearer.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 1_700_000_000_000,
    });
    engine.register_static(RegisteredCanary {
        id: route_id,
        kind: CanaryKind::Route,
        token: static_route.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 1_700_000_000_000,
    });

    let root = normalize_path("/api/v1/items").unwrap();
    let aws_headers = vec![(
        "Authorization".to_owned(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ff",
            aws.token
        ),
    )];
    let bearer_headers = vec![("Authorization".to_owned(), format!("Bearer {static_bearer}"))];
    let route_path = normalize_path(static_route).unwrap();

    assert!(engine.scan_http_headers_and_uri(&root, None, &aws_headers).is_some());
    assert!(engine.match_ssh_pubkey(ssh_fp).is_some());
    assert!(engine.scan_http_headers_and_uri(&root, None, &bearer_headers).is_some());
    assert!(engine.scan_http_headers_and_uri(&route_path, None, &[]).is_some());

    assert!(engine.revoke(aws_id));
    assert!(!engine.revoke(aws_id));
    assert!(!engine.revoke(missing_id));
    assert!(engine.revoke(ssh_id));
    assert!(engine.revoke(bearer_id));
    assert!(engine.revoke(route_id));

    assert_eq!(engine.scan_http_headers_and_uri(&root, None, &aws_headers), None);
    assert_eq!(engine.match_ssh_pubkey(ssh_fp), None);
    assert_eq!(engine.scan_http_headers_and_uri(&root, None, &bearer_headers), None);
    assert_eq!(engine.scan_http_headers_and_uri(&route_path, None, &[]), None);
}

#[test]
fn test_semantic_nonce_and_route_canary_scan() {
    let engine = CanaryEngine::new(KeyRing::new(1, secret(23), Vec::new()), Vec::new());
    let nonce_id = CanaryId([0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 1]);
    let route_id = CanaryId([0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 2]);
    let bearer_id = CanaryId([0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 3]);
    let api_key_id = CanaryId([0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 4]);

    let nonce = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        nonce_id,
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    let route_tok = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let bearer_tok = engine.mint_stateless(
        CanaryKind::BearerToken,
        bearer_id,
        DEFAULT_HTTP_BEARER_SCOPE,
    );
    let api_key_tok = engine.mint_stateless(
        CanaryKind::ApiKey,
        api_key_id,
        DEFAULT_HTTP_API_KEY_SCOPE,
    );

    // Semantic nonce in query string.
    let api_path = normalize_path("/api/v1/profile").unwrap();
    let query_match = engine
        .scan_http_headers_and_uri(&api_path, Some(&format!("page=1&nonce={nonce}")), &[])
        .expect("semantic nonce in query should match");
    assert_eq!(query_match.canary_id, nonce_id);
    assert_eq!(query_match.kind, CanaryKind::SemanticNonce);

    // Semantic nonce in path segment.
    let nonce_path = normalize_path(&format!("/_internal/verify/{nonce}")).unwrap();
    let path_nonce_match = engine
        .scan_http_headers_and_uri(&nonce_path, None, &[])
        .expect("semantic nonce in path should match");
    assert_eq!(path_nonce_match.canary_id, nonce_id);
    assert_eq!(path_nonce_match.kind, CanaryKind::SemanticNonce);

    // Route canary in path segment and suffixed route path.
    let route_path = normalize_path(&format!("/_internal/canary/{route_tok}")).unwrap();
    let route_match = engine
        .scan_http_headers_and_uri(&route_path, None, &[])
        .expect("route canary in path should match");
    assert_eq!(route_match.canary_id, route_id);
    assert_eq!(route_match.kind, CanaryKind::Route);

    let suffixed_route = normalize_path(&format!("/_internal/ops/export-keys-{route_tok}")).unwrap();
    let suffixed_match = engine
        .scan_http_headers_and_uri(&suffixed_route, None, &[])
        .expect("suffixed route canary should match");
    assert_eq!(suffixed_match.canary_id, route_id);
    assert_eq!(suffixed_match.kind, CanaryKind::Route);

    // Bearer token, X-Api-Key, and Cookie extraction.
    let bearer_match = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[("Authorization".to_owned(), format!("Bearer {bearer_tok}"))],
        )
        .expect("bearer canary should match");
    assert_eq!(bearer_match.canary_id, bearer_id);
    assert_eq!(bearer_match.kind, CanaryKind::BearerToken);

    let api_key_match = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[("X-Api-Key".to_owned(), api_key_tok.clone())],
        )
        .expect("x-api-key canary should match");
    assert_eq!(api_key_match.canary_id, api_key_id);
    assert_eq!(api_key_match.kind, CanaryKind::ApiKey);

    let cookie_match = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[(
                "Cookie".to_owned(),
                format!("flag_only; theme=dark; session=\"{bearer_tok}\""),
            )],
        )
        .expect("cookie canary should match");
    assert_eq!(cookie_match.canary_id, bearer_id);
    assert_eq!(cookie_match.kind, CanaryKind::BearerToken);

    // Non-canary normal traffic returns None.
    assert_eq!(
        engine.scan_http_headers_and_uri(
            &api_path,
            Some("page=2&sort=asc&token=not-a-canary"),
            &[
                ("Authorization".to_owned(), "Bearer regular-user-jwt-token".to_owned()),
                ("X-Api-Key".to_owned(), "user-api-key-12345".to_owned()),
                ("Cookie".to_owned(), "session=normal_session_value; csrf=xyz".to_owned()),
            ],
        ),
        None
    );
}

#[test]
fn test_semantic_nonce_does_not_shadow_higher_severity_canaries() {
    let aws_id = CanaryId([0x11, 0, 0, 0, 0, 0, 0, 1]);
    let nonce_id = CanaryId([0x11, 0, 0, 0, 0, 0, 0, 2]);
    let route_id = CanaryId([0x11, 0, 0, 0, 0, 0, 0, 3]);
    let bearer_id = CanaryId([0x11, 0, 0, 0, 0, 0, 0, 4]);
    let api_key_id = CanaryId([0x11, 0, 0, 0, 0, 0, 0, 5]);

    let mut engine = CanaryEngine::new(KeyRing::new(1, secret(31), Vec::new()), Vec::new());
    let aws = engine.mint_aws_keypair(aws_id);
    engine.register_static(aws.clone());

    let nonce = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        nonce_id,
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    let route_tok = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let bearer_tok = engine.mint_stateless(
        CanaryKind::BearerToken,
        bearer_id,
        DEFAULT_HTTP_BEARER_SCOPE,
    );
    let api_key_tok = engine.mint_stateless(
        CanaryKind::ApiKey,
        api_key_id,
        DEFAULT_HTTP_API_KEY_SCOPE,
    );

    let api_path = normalize_path("/api/v1/profile").unwrap();

    // Query semantic nonce + Authorization Bearer canary -> Bearer wins.
    let m_bearer = engine
        .scan_http_headers_and_uri(
            &api_path,
            Some(&format!("nonce={nonce}")),
            &[("Authorization".to_owned(), format!("Bearer {bearer_tok}"))],
        )
        .expect("bearer canary must outrank query semantic nonce");
    assert_eq!(m_bearer.canary_id, bearer_id);
    assert_eq!(m_bearer.kind, CanaryKind::BearerToken);

    // Path semantic nonce + AWS SigV4 canary -> AwsAccessKey wins.
    let nonce_path = normalize_path(&format!("/_internal/verify/{nonce}")).unwrap();
    let m_aws = engine
        .scan_http_headers_and_uri(
            &nonce_path,
            None,
            &[(
                "Authorization".to_owned(),
                format!(
                    "AWS4-HMAC-SHA256 Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab",
                    aws.token
                ),
            )],
        )
        .expect("aws canary must outrank path semantic nonce");
    assert_eq!(m_aws.canary_id, aws_id);
    assert_eq!(m_aws.kind, CanaryKind::AwsAccessKey);

    // Cookie semantic nonce before Cookie API key canary -> ApiKey wins.
    let m_cookie_api = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[(
                "Cookie".to_owned(),
                format!("sem={nonce}; api={api_key_tok}"),
            )],
        )
        .expect("api key cookie must outrank earlier semantic cookie");
    assert_eq!(m_cookie_api.canary_id, api_key_id);
    assert_eq!(m_cookie_api.kind, CanaryKind::ApiKey);

    // Cookie semantic nonce + later X-Api-Key header -> ApiKey wins.
    let m_hdr_api = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[
                ("Cookie".to_owned(), format!("sem={nonce}; theme=dark")),
                ("X-Api-Key".to_owned(), api_key_tok.clone()),
            ],
        )
        .expect("x-api-key header must outrank earlier semantic cookie");
    assert_eq!(m_hdr_api.canary_id, api_key_id);
    assert_eq!(m_hdr_api.kind, CanaryKind::ApiKey);

    // Earlier semantic segment + later route segment -> Route wins.
    let combined_path =
        normalize_path(&format!("/_internal/verify/{nonce}/{route_tok}")).unwrap();
    let m_route = engine
        .scan_http_headers_and_uri(&combined_path, None, &[])
        .expect("route segment must outrank earlier semantic segment");
    assert_eq!(m_route.canary_id, route_id);
    assert_eq!(m_route.kind, CanaryKind::Route);

    // Semantic nonce still matches when no higher-severity canary is present.
    let m_sem = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[("Cookie".to_owned(), format!("sem={nonce}; theme=dark"))],
        )
        .expect("semantic nonce should match as fallback");
    assert_eq!(m_sem.canary_id, nonce_id);
    assert_eq!(m_sem.kind, CanaryKind::SemanticNonce);
}

#[test]
fn test_duplicate_static_canary_deterministic_latest_wins_and_revoke_fallback() {
    let id_first = CanaryId([0x22, 0, 0, 0, 0, 0, 0, 9]);
    let id_second = CanaryId([0x22, 0, 0, 0, 0, 0, 0, 1]);
    let shared_key = "dup_static_api_key_token";
    let rotated_key = "rotated_static_api_key_token";

    let mut engine = CanaryEngine::new(KeyRing::new(1, secret(37), Vec::new()), Vec::new());
    engine.register_static(RegisteredCanary {
        id: id_first,
        kind: CanaryKind::ApiKey,
        token: shared_key.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 1,
    });
    engine.register_static(RegisteredCanary {
        id: id_second,
        kind: CanaryKind::ApiKey,
        token: shared_key.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 2,
    });

    let api_path = normalize_path("/api/v1/items").unwrap();
    let shared_headers = vec![("X-Api-Key".to_owned(), shared_key.to_owned())];

    let first_match = engine
        .scan_http_headers_and_uri(&api_path, None, &shared_headers)
        .expect("duplicate static canary should match");
    assert_eq!(first_match.canary_id, id_second);

    // Revoking latest active entry deterministically falls back to the earlier active entry.
    assert!(engine.revoke(id_second));
    let fallback_match = engine
        .scan_http_headers_and_uri(&api_path, None, &shared_headers)
        .expect("remaining active duplicate should still match");
    assert_eq!(fallback_match.canary_id, id_first);

    // Replacing id_first with a new token removes the old token from the index.
    engine.register_static(RegisteredCanary {
        id: id_first,
        kind: CanaryKind::ApiKey,
        token: rotated_key.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 3,
    });
    assert_eq!(
        engine.scan_http_headers_and_uri(&api_path, None, &shared_headers),
        None
    );
    let rotated_match = engine
        .scan_http_headers_and_uri(
            &api_path,
            None,
            &[("X-Api-Key".to_owned(), rotated_key.to_owned())],
        )
        .expect("rotated static token should match");
    assert_eq!(rotated_match.canary_id, id_first);

    // Overwriting an active canary with revoked=true removes it from the index.
    engine.register_static(RegisteredCanary {
        id: id_first,
        kind: CanaryKind::ApiKey,
        token: rotated_key.to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: true,
        created_at_ms: 4,
    });
    assert_eq!(
        engine.scan_http_headers_and_uri(
            &api_path,
            None,
            &[("X-Api-Key".to_owned(), rotated_key.to_owned())],
        ),
        None
    );
}

#[test]
fn test_sigv4_invalid_first_credential_continues_to_valid() {
    let aws_id = CanaryId([0x33, 0, 0, 0, 0, 0, 0, 1]);
    let mut engine = CanaryEngine::new(KeyRing::new(1, secret(43), Vec::new()), Vec::new());
    let aws = engine.mint_aws_keypair(aws_id);
    engine.register_static(aws.clone());

    let root = normalize_path("/s3/bucket").unwrap();
    let headers = vec![(
        "Authorization".to_owned(),
        format!(
            "AWS4-HMAC-SHA256 Credential=invalid/20261219/us-east-1/s3/aws4_request, Credential={}/20261219/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
            aws.token
        ),
    )];
    let matched = engine
        .scan_http_headers_and_uri(&root, None, &headers)
        .expect("valid second Credential= field should still match");
    assert_eq!(matched.canary_id, aws_id);
    assert_eq!(matched.kind, CanaryKind::AwsAccessKey);
}

#[test]
fn test_serde_roundtrip_and_keyring_debug_redacted() {
    let raw_secret = secret(42);
    let keyring = KeyRing::new(2, raw_secret, vec![(1, secret(41))]);
    let debug_out = format!("{keyring:?}");
    assert!(debug_out.contains("redacted"));
    assert!(!debug_out.contains(&format!("{raw_secret:?}")));

    let id = CanaryId([9, 8, 7, 6, 5, 4, 3, 2]);
    let id_json = serde_json::to_string(&id).unwrap();
    assert_eq!(serde_json::from_str::<CanaryId>(&id_json).unwrap(), id);

    let kind_json = serde_json::to_string(&CanaryKind::McpBaitTool).unwrap();
    assert_eq!(kind_json, r#""mcp_bait_tool""#);
    assert_eq!(
        serde_json::from_str::<CanaryKind>(&kind_json).unwrap(),
        CanaryKind::McpBaitTool
    );

    let reg = RegisteredCanary {
        id,
        kind: CanaryKind::AwsAccessKey,
        token: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret: Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
        scope: "aws:iam".to_owned(),
        revoked: false,
        created_at_ms: 1_700_000_000_123,
    };
    let reg_json = serde_json::to_string(&reg).unwrap();
    assert_eq!(serde_json::from_str::<RegisteredCanary>(&reg_json).unwrap(), reg);

    let cm = CanaryMatch {
        canary_id: id,
        kind: CanaryKind::SemanticNonce,
        token_hash: [0x5a; 32],
        source: "query".to_owned(),
    };
    let cm_json = serde_json::to_string(&cm).unwrap();
    assert_eq!(serde_json::from_str::<CanaryMatch>(&cm_json).unwrap(), cm);
}

#[test]
fn test_scan_http_headers_and_uri_iter_and_static_kind_counts() {
    let bearer_id = CanaryId([0x44, 0, 0, 0, 0, 0, 0, 1]);
    let api_id = CanaryId([0x44, 0, 0, 0, 0, 0, 0, 2]);
    let sem_id = CanaryId([0x44, 0, 0, 0, 0, 0, 0, 3]);
    let mut engine = CanaryEngine::new(KeyRing::new(1, secret(61), Vec::new()), Vec::new());

    // No static canaries registered yet -> clean cookie scan returns None.
    assert_eq!(
        engine.scan_http_headers_and_uri_iter(
            "/api/v1/items",
            Some("k=normal"),
            [("cookie", "a=static_bearer_val; b=static_api_val")],
        ),
        None
    );

    engine.register_static(RegisteredCanary {
        id: bearer_id,
        kind: CanaryKind::BearerToken,
        token: "static_bearer_val".to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 1,
    });
    engine.register_static(RegisteredCanary {
        id: api_id,
        kind: CanaryKind::ApiKey,
        token: "static_api_val".to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 2,
    });

    // Both static BearerToken and ApiKey active in cookies (single-hash lookup path).
    let m_bearer = engine
        .scan_http_headers_and_uri_iter(
            "/api/v1/items",
            None,
            [("Cookie", "k=static_bearer_val")],
        )
        .expect("static bearer cookie matches");
    assert_eq!(m_bearer.canary_id, bearer_id);
    assert_eq!(m_bearer.kind, CanaryKind::BearerToken);

    let m_api = engine
        .scan_http_headers_and_uri_iter("/api/v1/items", None, [("Cookie", "k=static_api_val")])
        .expect("static api_key cookie matches");
    assert_eq!(m_api.canary_id, api_id);
    assert_eq!(m_api.kind, CanaryKind::ApiKey);

    // Revoking drops static count to 0; stateless semantic nonce fallback still fires.
    let nonce = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        sem_id,
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    assert!(engine.revoke(bearer_id));
    assert!(engine.revoke(api_id));
    let cookie_val = format!("b=static_api_val; s={nonce}");
    let m_sem = engine
        .scan_http_headers_and_uri_iter("/api/v1/items", None, [("cookie", cookie_val.as_str())])
        .expect("semantic fallback still works after static revocation");
    assert_eq!(m_sem.canary_id, sem_id);
    assert_eq!(m_sem.kind, CanaryKind::SemanticNonce);

    // Re-registering reactivates static kind count.
    engine.register_static(RegisteredCanary {
        id: api_id,
        kind: CanaryKind::ApiKey,
        token: "static_api_val".to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 3,
    });
    let m_api_again = engine
        .scan_http_headers_and_uri_iter("/api/v1/items", None, [("x-api-key", "static_api_val")])
        .expect("re-registered static api_key matches");
    assert_eq!(m_api_again.canary_id, api_id);
}

proptest! {
    #[test]
    fn prop_forged_strings_never_verify_without_keyring(
        key in any::<[u8; 32]>(),
        forged in "\\PC{0,128}",
    ) {
        let engine = CanaryEngine::new(KeyRing::new(1, key, Vec::new()), Vec::new());
        for kind in [
            CanaryKind::Route,
            CanaryKind::BearerToken,
            CanaryKind::ApiKey,
            CanaryKind::AwsAccessKey,
            CanaryKind::SshPubKey,
            CanaryKind::SemanticNonce,
            CanaryKind::McpBaitTool,
        ] {
            prop_assert_eq!(engine.verify_stateless(kind, &forged, "scope"), None);
        }
    }

    #[test]
    fn prop_forged_base64url_tokens_never_verify(
        key in any::<[u8; 32]>(),
        forged in "[A-Za-z0-9_-]{34}",
    ) {
        let engine = CanaryEngine::new(KeyRing::new(1, key, Vec::new()), Vec::new());
        prop_assert_eq!(
            engine.verify_stateless(CanaryKind::BearerToken, &forged, DEFAULT_HTTP_BEARER_SCOPE),
            None
        );
    }

    #[test]
    fn prop_scan_http_headers_and_uri_never_panics(
        query in prop::option::of("\\PC{0,128}"),
        auth in prop::option::of("\\PC{0,128}"),
        cookie in prop::option::of("\\PC{0,128}"),
        api_key in prop::option::of("\\PC{0,128}"),
    ) {
        let engine = CanaryEngine::new(KeyRing::new(1, secret(55), Vec::new()), Vec::new());
        let path = normalize_path("/api/v1/resource").unwrap();
        let mut headers = Vec::new();
        if let Some(v) = auth {
            headers.push(("Authorization".to_owned(), v));
        }
        if let Some(v) = cookie {
            headers.push(("Cookie".to_owned(), v));
        }
        if let Some(v) = api_key {
            headers.push(("X-Api-Key".to_owned(), v));
        }
        let _ = engine.scan_http_headers_and_uri(&path, query.as_deref(), &headers);
    }
}
