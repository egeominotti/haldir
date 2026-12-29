//! Code that needs no tag, because the page puts the input into a script or an attribute without quotes.

/// How much is read behind a place where the input could leave the string of the page.
const MAX_CODE_BYTES: usize = 96;

/// Functions that an attacker calls, or hands over by name: `alert(1)`, `[1].map(alert)`, `a=alert,a(1)`.
const DIALOGS: &[&[u8]] = &[b"alert", b"confirm", b"prompt", b"eval"];

/// Functions that load or run something. They are words of code as well, so they have to be called.
const CALLS: &[&[u8]] = &[b"import", b"fetch", b"Function", b"setTimeout", b"setInterval", b"atob"];

/// Objects of the page, with what follows them in code.
const OBJECTS: &[&[u8]] = &[
    b"document.", b"document[", b"location=", b"location.", b"new Image", b"print()",
];

/// What may stand in front of a function with a `.` between: `top.alert(1)`, but not `server.prompt('x')`.
const GLOBALS: &[&[u8]] = &[b"window", b"self", b"top", b"parent", b"globalThis", b"frames"];

/// Finds what ends the string, the number or the template of a script and goes on with code: `x";alert(1)//`,
/// `'-alert(1)-'`, `1;alert(1)` and `${alert(1)}`. With `in_attribute` also a handler in an attribute without
/// quotes, where a blank is enough: `x onfocus=alert(1) autofocus`.
pub(super) fn scan_string_breakout(input: &[u8], in_attribute: bool) -> Option<&'static str> {
    let behind = |at: usize| input.get(at..).unwrap_or(&[]);
    // Only the first quote of a kind can close the string of the page.
    let is_left = b"\"'`".iter().any(|quote| {
        input.iter().position(|c| c == quote).is_some_and(|at| behind_operator(behind(at + 1)).is_some_and(|code| {
            // `"%s=%s", eval(x)`: with most operators, a string that ends again is a string of the text.
            // A backtick also calls: `alert`1``.
            let is_open = *quote == b'`' || matches!(code.first(), Some(b';' | b',' | b')' | b'}' | b']')) || behind(at + 1).starts_with(b"\n");
            let end = if is_open { None } else { code.iter().position(|c| c == quote) };
            runs_code(code.get(..end.unwrap_or(code.len())).unwrap_or(code), false)
        }))
    });
    let digits = input.iter().take_while(|b| b.is_ascii_digit()).count();
    if is_left || (digits > 0 && behind_operator(behind(digits)).is_some_and(|code| runs_code(code, false))) {
        return Some("xss:js_string");
    }
    input.windows(2).enumerate().find_map(|(at, pair)| match pair {
        b"${" if runs_code(behind(at + 2), true) => Some("xss:js_string"),
        [b'o' | b'O', b'n' | b'N'] if in_attribute && is_bare_handler(input, at) => Some("xss:event_handler"),
        _ => None,
    })
}

/// Whether the `on` at `at` starts an attribute that holds code.
fn is_bare_handler(input: &[u8], at: usize) -> bool {
    if !at.checked_sub(1).and_then(|before| input.get(before)).is_some_and(|b| b.is_ascii_whitespace() || *b == b'/') { return false; }
    let name = input.get(at..).unwrap_or(&[]);
    let len = name.iter().take(24).take_while(|b| b.is_ascii_alphabetic()).count();
    let value = name.get(len..).unwrap_or(&[]).trim_ascii_start();
    len >= 5 && value.strip_prefix(b"=").is_some_and(|code| runs_code(code, false))
}

/// What follows the operator that has to stand between a value and the next expression.
fn behind_operator(rest: &[u8]) -> Option<&[u8]> {
    let text = rest.trim_ascii_start();
    if let Some(code) = [b"in ".as_slice(), b"instanceof "].iter().find_map(|word| text.strip_prefix(*word)) { return Some(code); }
    let is_operator = text.first().is_some_and(|b| b";-+*/%|&,?^=!<>)}]".contains(b));
    (is_operator || (rest.first() == Some(&b'\n') && !text.is_empty())).then_some(text)
}

/// Whether `rest` starts with code that calls one of the functions above. The end of the line ends it, and so do
/// two words side by side. A template of the site itself may read an object, as in `${location.path}`.
fn runs_code(rest: &[u8], in_template: bool) -> bool {
    let near = rest.get(..MAX_CODE_BYTES).unwrap_or(rest).trim_ascii_start();
    let line = near.split(|b| *b == b'\n').next().unwrap_or(near);
    let are_words = |w: &[u8]| matches!(w, [a, b' ', b] if is_name(*a) && b.is_ascii_alphabetic());
    let len = line.windows(3).enumerate().position(|(at, w)| are_words(w) && !line.get(..at + 1).is_some_and(|code| code.ends_with(b"new")));
    let code = line.get(..len.map_or(line.len(), |at| at + 1)).unwrap_or(line);
    (0..code.len()).filter(|at| is_global(code.get(..*at).unwrap_or(&[]))).any(|at| {
        let text = code.get(at..).unwrap_or(&[]);
        let next = |name: &[u8]| text.strip_prefix(name).map(|behind| behind.first().copied().unwrap_or(b' '));
        DIALOGS.iter().any(|name| next(name).is_some_and(|b| b"(`);,]?[}".contains(&b)))
            || CALLS.iter().any(|name| match text.strip_prefix(*name).and_then(<[u8]>::split_first) {
                Some((b'(', rest)) => rest.first() != Some(&b')'),
                // `Function`alert(1)``, but not `:keyword:`!import` statement`.
                Some((b'`', rest)) => *name != b"import" && rest.contains(&b'`'),
                _ => false,
            })
            || (!in_template && (is_indexed(text) || is_escaped_letter(text)))
            || (!in_template && OBJECTS.iter().any(|name| next(name).is_some_and(|b| !b.is_ascii_whitespace() || name.ends_with(b")"))))
    })
}

/// `window['alert']` and `top[/al/.source+/ert/.source]`, but not `self[index]`.
fn is_indexed(text: &[u8]) -> bool {
    let index = GLOBALS.iter().find_map(|name| text.strip_prefix(*name)?.strip_prefix(b"["));
    index.is_some_and(|index| matches!(index.first(), Some(b'\'' | b'"' | b'`' | b'/' | b'(')))
}

/// A letter of a name as `\u0061` or `\u{61}`. Strings hold other characters that way, such as `\u003c`.
fn is_escaped_letter(text: &[u8]) -> bool {
    let Some(code) = text.strip_prefix(b"\\u") else { return false };
    let digits = code.strip_prefix(b"{").unwrap_or(code);
    let zeros = digits.iter().take_while(|b| **b == b'0').count();
    (code.len() != digits.len() || zeros == 2)
        && matches!(digits.get(zeros..), Some([b'4'..=b'7', low, next, ..]) if low.is_ascii_hexdigit() && !next.is_ascii_hexdigit() | (zeros == 2))
}

/// Whether a name that starts behind `before` is one of the page, and neither the end of a longer name nor a
/// member of another object.
fn is_global(before: &[u8]) -> bool {
    // `--location=x` is an option, `$class -> import(x)` is Perl.
    if before.ends_with(b"--") || before.trim_ascii_end().ends_with(b"->") { return false; }
    match before.split_last() {
        Some((b'\\', _)) => false,
        Some((b'.', object)) => {
            let len = object.iter().rev().take_while(|b| is_name(**b)).count();
            len == 0 || object.get(object.len() - len..).is_some_and(|name| GLOBALS.contains(&name))
        }
        Some((last, _)) => !is_name(*last),
        None => true,
    }
}

const fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}
