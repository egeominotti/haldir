//! XML that reads a file, in forms that libxml2 accepted and answered with the content of the file.

use haldir_core::{WafConfig, WafFindingKind, WafRequestView, inspect_request};

fn is_found(body: &[u8]) -> bool {
    let cfg = WafConfig {
        enabled: true,
        inspect_post_body_bytes: 65_536,
        ..WafConfig::default()
    };
    let req = WafRequestView {
        method: "POST",
        path: "/import",
        query: None,
        headers: &[("Content-Type", "application/xml")],
        body: Some(body),
        is_http10: false,
    };
    inspect_request(&cfg, &req).is_some_and(|f| f.kind == WafFindingKind::SyntacticXxe)
}

#[test]
fn an_inclusion_is_found_under_any_prefix() {
    for attack in [
        r#"<r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></r>"#,
        r#"<r xmlns:z="http://www.w3.org/2001/XInclude"><z:include href="/etc/passwd" parse="text"/></r>"#,
        r#"<include xmlns="http://www.w3.org/2001/XInclude" href='/etc/passwd' parse="text"/>"#,
        "<r xmlns:xi='http://www.w3.org/2001/XInclude'><xi:include\nparse='text'\nhref = '/etc/passwd'/></r>",
    ] {
        assert!(is_found(attack.as_bytes()), "{attack}");
    }
    for text in [
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="common.xsl"/></xsl:stylesheet>"#,
        r#"<p>The namespace is http://www.w3.org/2001/XInclude, see <a href="/docs">here</a>.</p>"#,
        r#"<esi:include src="/menu"/>"#,
    ] {
        assert!(!is_found(text.as_bytes()), "{text}");
    }
}

/// The bytes are `<?xml version="1.0" encoding="IBM037"?><!DOCTYPE r [<!ENTITY x SYSTEM "/etc/passwd">]><r>&x;</r>`,
/// written by a converter and not by Haldir.
#[test]
fn a_document_in_the_character_set_of_mainframes_is_read() {
    let hex = "4c6fa7949340a58599a28996957e7ff14bf07f4085958396848995877e7fc9c2d4f0f3f77f6f6e4c5ac4d6c3e3e8d7c5409940ba4c5ac5d5e3c9e3e840a740e2e8e2e3c5d4407f6185a383619781a2a2a6847f6ebb6e4c996e50a75e4c61996e";
    let attack: Vec<u8> = (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect();
    assert!(is_found(&attack));
    // Code pages 500 and 1047 have `!` and the brackets in other places.
    let other: Vec<u8> = attack.iter().map(|b| match b { 0x5a => 0x4f, 0xba => 0xad, 0xbb => 0xbd, b => *b }).collect();
    assert!(is_found(&other));
    let harmless: Vec<u8> = attack.iter().copied().take(39).chain([0x4c, 0x99, 0x61, 0x6e]).collect();
    assert!(!is_found(&harmless));
}
