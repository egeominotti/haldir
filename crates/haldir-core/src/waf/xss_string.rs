//! Code that needs no tag, because the page puts the input into a script or an attribute without quotes.

/// How much is read behind a place where the input could leave the string of the page.
const MAX_CODE_BYTES: usize = 96;

/// Functions that an attacker calls, or hands over by name: `alert(1)`, `[1].map(alert)`, `a=alert,a(1)`.
const DIALOGS: &[&[u8]] = &[b"alert", b"confirm", b"prompt", b"eval"];

/// Functions that load or run something. They are words of code as well, so they have to be called.
const CALLS: &[&[u8]] = &[b"import", b"fetch", b"Function", b"setTimeout", b"setInterval", b"atob"];

/// Objects of the page, with what follows them in code.
const OBJECTS: &[&[u8]] = &[
    b"window[", b"self[", b"top[", b"parent[", b"globalThis[", b"frames[", b"document.", b"document[", b"location=", b"location.",
    b"new Image", b"\\u00", b"\\u{", b"print()",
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
        input.iter().position(|c| c == quote).is_some_and(|at| behind_operator(behind(at + 1)).is_some_and(|code| runs_code(code, false)))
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
    let is_operator = text.first().is_some_and(|b| b";-+*/%|&,?:^=!<>)}]".contains(b));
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
            || CALLS.iter().any(|name| next(name).is_some_and(|b| matches!(b, b'(' | b'`')))
            || (!in_template && OBJECTS.iter().any(|name| next(name).is_some_and(|b| !b.is_ascii_whitespace() || name.ends_with(b")"))))
    })
}

/// Whether a name that starts behind `before` is one of the page, and neither the end of a longer name nor a
/// member of another object.
fn is_global(before: &[u8]) -> bool {
    match before.split_last() {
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
