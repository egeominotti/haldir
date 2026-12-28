//! Uploads that a backend decodes, and the limits of the document, template and operator checks:
//! each one with the payload it must find and the ordinary text next to it.

use haldir_core::{WafConfig, WafFindingKind, WafRequestView, inspect_request};

use WafFindingKind::{SyntacticNosqli, SyntacticSsti, SyntacticXxe};

fn inspect(query: Option<&str>, content_type: &str, body: &[u8]) -> Option<WafFindingKind> {
    let req = WafRequestView {
        method: "POST",
        path: "/api/content",
        query,
        headers: &[("Content-Type", content_type)],
        body: Some(body),
        is_http10: false,
    };
    let cfg = WafConfig { enabled: true, inspect_post_body_bytes: 65_536, ..WafConfig::default() };
    inspect_request(&cfg, &req).map(|f| f.kind)
}

fn json(text: &str) -> Option<WafFindingKind> {
    inspect(None, "application/json", serde_json::json!({ "content": text }).to_string().as_bytes())
}

fn xml(text: &str) -> Option<WafFindingKind> {
    inspect(None, "application/xml", text.as_bytes())
}

/// One part with `headers` and `body`, whose lines end with `eol`.
fn part(headers: &str, body: &[u8], eol: &str) -> Option<WafFindingKind> {
    let mut text = format!("--b{eol}Content-Disposition: form-data; {headers}{eol}{eol}").into_bytes();
    text.extend_from_slice(body);
    text.extend_from_slice(format!("{eol}--b--{eol}").as_bytes());
    inspect(None, "multipart/form-data; boundary=b", &text)
}

fn encoded(encoding: &str, body: &str) -> Option<WafFindingKind> {
    part(&format!("name=\"note\"\r\nContent-Transfer-Encoding: {encoding}"), body.as_bytes(), "\r\n")
}

fn base64(text: &str) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in text.as_bytes().chunks(3) {
        let bits = group.iter().chain([&0, &0]).take(3).fold(0_u32, |bits, b| (bits << 8) | u32::from(*b));
        for at in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * at)) as usize & 63];
            out.push(if at <= group.len() { char::from(digit) } else { '=' });
        }
    }
    out
}

const SQLI: &str = "1' UNION SELECT user,pass FROM users-- ";

#[test]
fn a_binary_upload_is_known_by_its_first_bytes() {
    let upload = "name=\"file\"; filename=\"a.dat\"\r\nContent-Type: application/x-shop";
    for magic in [
        &b"\x89PNG\r\n\x1a\n"[..], b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-", b"PK\x03\x04", b"\x1f\x8b\x08",
    ] {
        let body = [magic, b" ", SQLI.as_bytes()].concat();
        assert_eq!(part(upload, &body, "\r\n"), None, "{magic:?}");
        // The same bytes in a field that is no upload are text for the application.
        assert!(part("name=\"file\"", &body, "\r\n").is_some(), "{magic:?}");
    }
    assert!(part(upload, SQLI.as_bytes(), "\r\n").is_some(), "text in an upload is read");
}

#[test]
fn a_part_whose_lines_end_with_a_line_feed_is_read_to_its_end() {
    assert!(part("name=\"q\"", SQLI.as_bytes(), "\n").is_some());
    assert!(part("name=\"q\"", b"1' or '1'='1", "\n").is_some());
}

/// A `>` as the third of three bytes is `+` in base64, and a `?` is `/`. A decoder that dropped them
/// would read everything behind them shifted.
#[test]
fn every_digit_of_base64_is_read() {
    for (lead, digit) in [("ab>", '+'), ("ab?", '/')] {
        let text = format!("{lead}{SQLI}");
        assert!(part("name=\"note\"", text.as_bytes(), "\r\n").is_some(), "as plain text: {text}");
        let body = base64(&text);
        assert_eq!(body.chars().nth(3), Some(digit), "{body}");
        assert!(encoded("base64", &body).is_some(), "{body}");
        let url_safe = body.replace('+', "-").replace('/', "_");
        assert!(encoded("base64", &url_safe).is_some(), "Node.js reads {url_safe}");
    }
}

#[test]
fn bytes_that_a_base64_decoder_skips_do_not_hide_a_payload() {
    let body = base64(SQLI);
    let (start, end) = body.split_at(9);
    for noise in ["_", "-", "!", "\r\n", "="] {
        let noisy = format!("{start}{noise}{end}");
        assert!(encoded("base64", &noisy).is_some(), "{noisy:?}");
    }
    assert!(encoded("base64", &format!("===={body}")).is_some(), "padding before the first digit is skipped");
}

#[test]
fn a_part_is_decoded_only_as_its_header_says() {
    let text = format!("ab>{SQLI}");
    let url_safe = base64(&text).replace('+', "-");
    assert_eq!(part("name=\"token\"", url_safe.as_bytes(), "\r\n"), None, "the application gets the token as it is");
    let quoted = "=3Cscript=3Ealert(1)=3C/script=3E";
    assert!(encoded("quoted-printable", quoted).is_some());
    assert_eq!(encoded("base64", quoted), None, "no backend reads this as quoted-printable");
    assert!(encoded("quoted-printable", "=3Cscr=\r\nipt=3Ealert(1)=3C/script=3E").is_some(), "a joined line");
}

#[test]
fn each_sign_of_an_external_entity_is_enough() {
    for body in [
        "<!ENTITY x SYSTEM \"x.dtd\">",
        "<!ENTITY x PUBLIC \"a\" \"x.dtd\">",
        "<!ENTITY % x \"y\">",
        "<!ENTITY x \"file:///etc/passwd\">",
        "<!ENTITY %",
        // Behind a harmless entity, and behind a `>` inside a quoted value.
        "<a/><!ENTITY a \"b\"><!ENTITY c SYSTEM \"x\">",
        "<!ENTITY x \"a>b\" SYSTEM \"x.dtd\">",
    ] {
        assert_eq!(xml(body), Some(SyntacticXxe), "{body}");
    }
    for body in ["<!ENTITY copy \"(c)\">", "<!DOCTYPE html><p>Write <!ENTITY copy \"(c)\"> for it.</p>"] {
        assert_eq!(xml(body), None, "{body}");
    }
}

#[test]
fn a_public_document_type_of_the_w3c_is_known_in_every_spelling() {
    for quote in ['"', '\''] {
        for scheme in ["http", "https"] {
            let doctype = format!("<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" {quote}{scheme}://www.w3.org/x.dtd{quote}><svg/>");
            assert_eq!(xml(&doctype), None, "{doctype}");
            let other = doctype.replace("www.w3.org", "www.w3.org.evil.example");
            assert_eq!(xml(&other), Some(SyntacticXxe), "{other}");
        }
    }
}

#[test]
fn a_template_probe_multiplies_two_small_numbers() {
    for probe in [
        "{{7*7}}", "{{77*77}}", "{{ 7 * 7 }}", "{{'7'*7}}", "{{7*\"7\"}}", "{{12345678*2}}",
        "{{7                     *7}}",
    ] {
        assert_eq!(json(probe), Some(SyntacticSsti), "{probe}");
    }
    for text in [
        "{{qty*2}}", "{{2*qty}}", "{{ price * 2 }}", "{{123456789*2}}", "{{15\"*7}}", "{{*7}}", "{{7*}}",
        "{{7                        *7}}",
    ] {
        assert_eq!(json(text), None, "{text}");
    }
}

#[test]
fn an_operator_counts_only_as_a_whole_key_of_an_object() {
    for text in ["{$or:1}", "{\"$where\": 1}", "{'$where': 1}", "{a:1,$where:1}", "{a:1, $where: 1}", "{\"a\":{\"$in\" : []}}"] {
        assert_eq!(json(text), Some(SyntacticNosqli), "{text}");
    }
    for text in [
        "{\"my$where\": 1}", "{'us$in': 1}", "{\"$in1: only 3 left\"}", "{abc$in: 1}", "in US$, $in: 5",
        "{\"$where is it\": 1}",
    ] {
        assert_eq!(json(text), None, "{text}");
    }
}
