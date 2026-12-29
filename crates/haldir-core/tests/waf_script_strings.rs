//! Script injection where the page puts the input into a string, a number, a template, a link or an attribute
//! without quotes. Every attack here ran in Chromium in a page of that kind; none of them needs a tag.

use haldir_core::{WafConfig, WafFindingKind, WafRequestView, inspect_request};

fn is_found(text: &str) -> bool {
    let cfg = WafConfig {
        enabled: true,
        inspect_post_body_bytes: 1 << 20,
        ..WafConfig::default()
    };
    let req = WafRequestView {
        method: "POST",
        path: "/search",
        query: None,
        headers: &[("Content-Type", "text/plain")],
        body: Some(text.as_bytes()),
        is_http10: false,
    };
    inspect_request(&cfg, &req).is_some_and(|f| f.kind == WafFindingKind::SyntacticXss)
}

const CODE: &[&str] = &["alert(1)", "alert`1`", "top.alert(1)", "window[`alert`](1)", "(alert)(1)", "[1].map(alert)", "self.alert(1)", "confirm(1)"];

/// A number ends a statement as well, and the page can hand code over in `window.name`.
#[test]
fn code_behind_a_number_and_a_bracket() {
    let texts = ["1}alert(1);{", "1)alert(1);if(1", "1) alert(1);if(1", "1;a=alert,a(1)", "';document.children[0].innerHTML=name//", "';document.firstElementChild.innerHTML=name//"];
    let missed: Vec<_> = texts.iter().filter(|text| !is_found(text)).collect();
    assert!(missed.is_empty(), "not found: {missed:#?}");
}

#[test]
fn code_behind_a_string_that_the_input_closes_is_found() {
    let forms = [
        "x{q};{a}//", "x{q};{a};{q}", "x{q}-{a}-{q}", "x{q}+{a}+{q}", "x{q}*{a}*{q}", "x{q}|{a}|{q}", "x{q},{a},{q}", "x{q}||{a}||{q}",
        "x{q}?{a}:{q}", "x{q}^{a}^{q}", "x{q}\n{a}//", "x{q};{a};var b={q}", "x{q}in {a}//", "x{q}=={a}=={q}",
    ];
    let mut missed = Vec::new();
    for quote in ["\"", "'", "`"] {
        for form in forms {
            for code in CODE.iter().filter(|code| quote != "`" || !code.contains('`')) {
                let attack = form.replace("{q}", quote).replace("{a}", code);
                if !is_found(&attack) { missed.push(attack); }
            }
        }
    }
    assert!(missed.is_empty(), "{} not found: {missed:#?}", missed.len());
}

#[test]
fn code_in_numbers_templates_links_and_bare_attributes_is_found() {
    for attack in [
        "1;alert(1)//", "1-alert(1)", "1,confirm(1)", "1\nalert(1)//", "1==window['alert'](1)", "${alert(1)}", "x${top.alert(1)}", "${fetch(`//evil.test`)}",
        "javascript&colon;alert(1)", "&#106;avascript:alert(1)", "javascript&colon;window['alert'](1)",
        "x autofocus onfocus=alert(1) x=", "x type=image src=x: onerror=alert(1) ", "x/onfocus=alert(1)/autofocus",
        "';document.title=1//", "\";location='//evil.test'//", "';new Image().src='//evil.test'//", "';fetch('//evil.test')//", "';print()//", "';\\u0061lert(1)//",
    ] {
        assert!(is_found(attack), "{attack:?}");
    }
}

#[test]
fn quotes_and_code_that_people_write_are_text() {
    for text in [
        "don't; alert me", "the 'x'; alert (see below)", "it's 5\" - alert the driver", "5\"; document the size", "\"Alert\" - (prompt) reply",
        "1; prompt delivery", "2 - alert level", "10, confirm", "1. confirm the order\n2. fetch the parcel", "rock 'n' roll, top. 10",
        "port = '/dev/tty'\nprint('ready')", "dir = 'x'\nbusy = True\nprint(\"go\")", "server.prompt('name', () => 1)", "alert('hello')", "if (a == '') alert('empty')",
        "`${location.start.line}:${location.end.line}`", "`Hello ${user.name}, ${confirm.text}`", "price is $5; {alert}", "onclick = handler", "set onload=true, onerror=false",
        ".replace(\"<\", \"\\\\u003c\")", "assert_width!(\"=\\u{338}\", 1, 2);", "(\"%C3%A9\", \"\\u00e9\", \"utf8\"),", "`:import(${path})`", "The :keyword:`!import` statement", "vmovdqa ${\\eval($i*16)}(%rdx)",
        "o.on(\"--location=LOCATION\", String,", "`&self[idx..]` to new positions", "format(\"%s=%s\", iv, eval(iv))", "\"// import() chunk loading\"", "tag === \"*\" && document.all) ?",
        "printf \"%s -> import(%s)\", $class", "`:eval`", "2024-document.pdf", "1719403932123-document.pdf", "3-location.jpg", "12 - document (1).pdf", "1) print() shows text on the screen", "1) confirm, 2) cancel",
        "1-confirm, 2-cancel", "You are a helpful assistant. ${prompt}", "Q&A: javascript&nbsp;basics", "R&D &#40;alert&#41;",
    ] {
        assert!(!is_found(text), "{text:?}");
    }
}

#[test]
fn repeated_openings_take_linear_time() {
    for unit in ["${", "\";", "';a", "1;", " on", " onfocus=", "`+", "${a", " onfocus=a.", "&colon;", "new "] {
        let flood = unit.repeat((1 << 20) / unit.len());
        let started = std::time::Instant::now();
        assert!(!is_found(&flood), "{unit:?}");
        assert!(started.elapsed().as_secs() < 5, "{unit:?} took {:?}", started.elapsed());
    }
}
