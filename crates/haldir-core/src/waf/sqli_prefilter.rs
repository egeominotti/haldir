//! Sound single-pass trigger prefilter for [`super::sqli_lexer::detect_syntactic_sqli`].
//!
//! Both `scan_context` (`TokenRing::has_trigger`) and `cut_off_expression` (`Expression::has_logic`)
//! require at least one grammatical SQL trigger token (`or`, `and`, `xor`, `union`, `select`,
//! `case`, `order`, `group`, `into`, `waitfor`, `sleep`, `benchmark`, stacked verbs, high-risk
//! DB packages/functions, `^`, `&&`, `||`, or `/*` block/conditional comments). Inputs with none
//! of these triggers skip `TokenRing` allocation, dialect iteration, and `cut_off_expression`.

use super::xss_shell_lexer::eq_ci;

/// Returns `true` iff `input` contains any token or operator capable of triggering either
/// `scan_context` or `cut_off_expression`. Never returns `false` on a true positive.
#[inline]
pub(super) fn has_sqli_trigger(input: &[u8]) -> bool {
    let mut i = 0usize;
    let len = input.len();
    while i < len {
        let b = input[i];
        match b {
            b'^' => return true,
            b'&' if input.get(i + 1) == Some(&b'&') => return true,
            b'|' if input.get(i + 1) == Some(&b'|') => return true,
            b'/' if input.get(i + 1) == Some(&b'*') => return true,
            b'0'..=b'9' => {
                i = skip_number(input, i);
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let mut j = i + 1;
                while let Some(&c) = input.get(j) {
                    if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if let Some(word) = input.get(i..j)
                    && is_sqli_trigger_word(word)
                {
                    return true;
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    false
}

#[inline]
pub(super) fn skip_number(input: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    if input[i] == b'0' && matches!(input.get(j), Some(b'x' | b'X' | b'b' | b'B')) {
        j += 1;
        while input.get(j).is_some_and(u8::is_ascii_hexdigit) {
            j += 1;
        }
        return j;
    }
    while input.get(j).is_some_and(|c| c.is_ascii_digit() || *c == b'.') {
        j += 1;
    }
    if matches!(input.get(j), Some(b'e' | b'E')) {
        let exp = j + 1 + usize::from(matches!(input.get(j + 1), Some(b'+' | b'-')));
        if input.get(exp).is_some_and(u8::is_ascii_digit) {
            j = exp + 1;
            while input.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
        }
    }
    j
}

#[inline]
fn is_sqli_trigger_word(w: &[u8]) -> bool {
    let Some(&first) = w.first() else { return false };
    match (w.len(), first | 0x20) {
        (2, b'o') => eq_ci(w, b"or"),
        (3, b'a') => eq_ci(w, b"and"),
        (3, b'x') => eq_ci(w, b"xor"),
        (4, b'c') => eq_ci(w, b"case"),
        (4, b'd') => eq_ci(w, b"drop"),
        (4, b'e') => eq_ci(w, b"exec"),
        (4, b'i') => eq_ci(w, b"into"),
        (5, b'g') => eq_ci(w, b"group"),
        (5, b'o') => eq_ci(w, b"order"),
        (5, b's') => eq_ci(w, b"sleep"),
        (5, b'u') => eq_ci(w, b"union"),
        (6, b'd') => eq_ci(w, b"delete"),
        (6, b'i') => eq_ci(w, b"insert"),
        (6, b's') => eq_ci(w, b"select"),
        (6, b'u') => eq_ci(w, b"update"),
        (7, b'd') => eq_ci(w, b"declare"),
        (7, b'e') => eq_ci(w, b"execute"),
        (7, b'w') => eq_ci(w, b"waitfor"),
        (8, b'p') => eq_ci(w, b"pg_sleep"),
        (8, b't') => eq_ci(w, b"truncate"),
        (8, b'u') => eq_ci(w, b"utl_http"),
        (9, b'b') => eq_ci(w, b"benchmark"),
        (9, b'd') => eq_ci(w, b"dbms_pipe") || eq_ci(w, b"dbms_lock") || eq_ci(w, b"dbms_ldap"),
        (9, b'l') => eq_ci(w, b"load_file"),
        (9, b'u') => eq_ci(w, b"updatexml"),
        (10, b'u') => eq_ci(w, b"utl_inaddr"),
        (10, b'x') => eq_ci(w, b"xp_dirtree"),
        (11, b'x') => eq_ci(w, b"xp_cmdshell"),
        (12, b'e') => eq_ci(w, b"extractvalue"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::byte_flags;
    use super::super::sqli_lexer::{detect_syntactic_sqli, detect_syntactic_sqli_unfiltered};
    use super::*;

    #[test]
    fn clean_browser_and_numeric_inputs_skip_full_lexer() {
        let clean = [
            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36".as_slice(),
            b"https://shop.example.com/category/shoes?page=2&sort=price",
            b"1735689600",
            b"O'Reilly",
            b"session_9a8b7c6d5e4f3a2b1c0d",
        ];
        for sample in clean {
            assert!(!has_sqli_trigger(sample), "unexpected trigger on {:?}", String::from_utf8_lossy(sample));
            let flags = byte_flags::scan(sample);
            assert_eq!(detect_syntactic_sqli(sample, flags), None);
        }
    }

    #[test]
    fn tricky_sqli_edge_cases_match_unfiltered_parity() {
        let payloads = [
            "1or 1=1-- -",
            "1e0or 1=1-- -",
            "1e+0or 1=1-- -",
            "0x1for 1=1-- -",
            "0b1or 1=1-- -",
            "1.5union select 1,2,3",
            "/*!50000select*/ 1",
            "1'/**/union/**/select 1,2-- -",
            "admin'-- -",
            "1'||'1'='1",
            "1'&&'1'='1",
            "1'^1#",
            "x' or 1 is not null-- -",
            "1; DROP TABLE users--",
            "dbms_pipe.receive_message('a',5)",
            "1 AND SLEEP(5)",
            "1; WAITFOR DELAY '0:0:5'--",
            "1 AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))",
            "1 UNION ALL TABLE users",
            "1 UNION VALUES(1)",
        ];
        for p in payloads {
            let b = p.as_bytes();
            let flags = byte_flags::scan(b);
            assert_eq!(
                detect_syntactic_sqli(b, flags),
                detect_syntactic_sqli_unfiltered(b, flags),
                "parity mismatch on {p:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn proptest_sqli_prefilter_exact_parity(s in "[a-zA-Z0-9_'\"()=<>!/*;,.&|^#@\\-+\\s]{0,64}") {
            let b = s.as_bytes();
            let flags = byte_flags::scan(b);
            prop_assert_eq!(
                detect_syntactic_sqli(b, flags),
                detect_syntactic_sqli_unfiltered(b, flags)
            );
        }
    }
}
