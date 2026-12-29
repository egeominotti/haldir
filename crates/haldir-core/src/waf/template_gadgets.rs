//! What an expression of a template needs to leave the template and reach the server.

use std::ops::Range;

use super::xss_shell_lexer::eq_ci;

/// Names of the engines and languages that no page has in an expression of its own.
const GADGETS: &[&[u8]] = &[
    // Python: Jinja2, Mako, Tornado.
    b"__class__", b"__mro__", b"__subclasses__", b"__globals__", b"__builtins__", b"__import__", b"__init__", b"cycler.", b"joiner.",
    b"lipsum.", b"namespace.", b"request.application", b"config.items", b"|attr(", b"_templatereference", b"\\x5f", b"\\u005f", b"\\137",
    b"popen", b"subprocess", b"check_output", b"globals()", b"open('/", b"open(\"/",
    // Ruby: ERB.
    b"%x(", b"%x[", b"%x{", b"exec '", b"exec \"", b"open('|", b"open(\"|", b"file.read", b"file.open", b"io.read('", b"io.read(\"", b"io.readlines(", b"env.to_a", b"send(:", b"send('", b"open3.",
    // JavaScript: EJS, Nunjucks, Handlebars, Pug.
    b"child_process", b"execsync", b"mainmodule", b".constructor.constructor", b".constructor(", b"['constructor", b"[\"constructor",
    // PHP: Twig, Smarty.
    b"_self.env", b"registerundefinedfiltercallback", b"system(", b"'system'", b"\"system\"", b"passthru'", b"passthru\"", b"passthru(", b"shell_exec'",
    b"shell_exec\"", b"shell_exec(", b"call_user_func", b"'exec'", b"\"exec\"",
    // Java: SpEL, FreeMarker, Velocity.
    b"t(java.", b"java.lang.runtime", b"processbuilder", b"freemarker.template.utility", b"getruntime(", b"class.forname", b"?new()",
    b"java.io.file(", b"java.util.scanner", b"java.nio.file.", b"getclass()", b"t(system)", b"t(runtime)",
    // Log4j, which looks up what it logs.
    b"jndi:", b":jndi}", b":-jndi}", b"${::-",
    // Files that a probe reads.
    b"'/etc/passwd", b"\"/etc/passwd", b"'/proc/self/", b"\"/proc/self/",
];

/// One bit for each pair of characters that a gadget starts with, so that most of a text is passed over quickly.
const STARTS: [u64; 256] = {
    let mut bits = [0u64; 256];
    let mut at = 0;
    while at < GADGETS.len() {
        if let [first, second, ..] = GADGETS[at] {
            let pair = pair_index(*first, *second);
            bits[pair / 64] |= 1 << (pair % 64);
        }
        at += 1;
    }
    bits
};

const fn pair_index(first: u8, second: u8) -> usize {
    ((first.to_ascii_lowercase() & 0x7f) as usize) << 7 | (second.to_ascii_lowercase() & 0x7f) as usize
}

/// The place of each gadget in `input`, in the order of their first bytes.
pub(super) fn gadgets_in(input: &[u8]) -> Vec<Range<usize>> {
    let mut places = Vec::new();
    for (at, pair) in input.windows(2).enumerate() {
        let &[first, second] = pair else { continue };
        let index = pair_index(first, second);
        if STARTS.get(index / 64).is_some_and(|bits| bits >> (index % 64) & 1 == 1) {
            // `"bundle exec " : ""` ends a string there, `exec "id"` starts one.
            let starts_string = |end: usize| input.get(end).is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'$'));
            let is_here = |gadget: &&&[u8]| {
                let end = at + gadget.len();
                input.get(at..end).is_some_and(|text| eq_ci(text, gadget)) && match **gadget {
                    b"exec '" | b"exec \"" => starts_string(end),
                    // `process.env.TO_ADDRESS`
                    b"env.to_a" => !input.get(end).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_'),
                    b"'system'" | b"\"system\"" | b"'exec'" | b"\"exec\"" => is_handed_over(input.get(..at).unwrap_or(&[])),
                    _ => true,
                }
            };
            places.extend(GADGETS.iter().filter(is_here).map(|gadget| at..at + gadget.len()));
        }
        if first == b'$' && second == b'{' { places.extend(hidden_letter(input, at)); }
        if matches!(first, b'\'' | b'"') { places.extend(glued_name(input, at)); }
    }
    places
}

/// How far back the call is looked for that takes the name of a function.
const MAX_CALL_BYTES: usize = 64;

/// `filter('system')`, `map(true ? 'system' : '')` and `set x=['system']`, but not `theme == 'system'`,
/// `includes('system')` or `filter(m => m.role == 'system')`.
fn is_handed_over(before: &[u8]) -> bool {
    let near = before.get(before.len().saturating_sub(MAX_CALL_BYTES)..).unwrap_or(before);
    let end = near.iter().rposition(|b| !matches!(b, b' ' | b'(' | b'[')).map_or(0, |at| at + 1);
    match near.get(..end).unwrap_or(&[]) {
        [.., b'=' | b'!' | b'<' | b'>', b'='] => return false,
        [.., b'='] => return true,
        _ => {}
    }
    let mut depth = 0u32;
    for (at, b) in near.iter().enumerate().rev() {
        match b {
            b'>' if at > 0 && near.get(at - 1) == Some(&b'=') => return false,
            b')' => depth += 1,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                let name = near.get(..at).unwrap_or(&[]).trim_ascii_end();
                if [b"filter".as_slice(), b"map", b"sort", b"reduce", b"find", b"method", b"send", b"send__"].iter().any(|call| name.ends_with(call)) { return true; }
            }
            _ => {}
        }
    }
    false
}

/// A lookup of Log4j that gives one letter, `${lower:j}` or `${env:NONE:-j}`: that is how `jndi` is hidden. A shell
/// has `${NAME:-j}`, with one colon.
fn hidden_letter(input: &[u8], at: usize) -> Option<Range<usize>> {
    let near = input.get(at + 2..)?;
    let near = near.get(..64).unwrap_or(near);
    let lookup = near.get(..near.iter().position(|b| *b == b'}')?)?;
    let colon = lookup.iter().position(|b| *b == b':')?;
    let (name, value) = lookup.split_at_checked(colon)?;
    let is_case = eq_ci(name, b"lower") || eq_ci(name, b"upper");
    let is_letter = match value {
        [b':', letter] => is_case && letter.is_ascii_alphabetic(),
        [b':', key @ .., b':', b'-', letter] => letter.is_ascii_alphabetic() && !key.contains(&b'{'),
        _ => false,
    };
    // The place of the letter, so that it also counts for a `${` in front of this one.
    is_letter.then_some(at + 2..at + 2 + lookup.len())
}

/// A name in two halves, `'__glob'+'als__'` or `'sys'~'tem'`. Nobody writes one word that way, unless the whole of
/// it is not to be seen. `at` is the first quote in the middle.
fn glued_name(input: &[u8], at: usize) -> Option<Range<usize>> {
    let quote = input.get(at).copied().filter(|b| matches!(b, b'\'' | b'"'))?;
    let is_name = |b: &u8| b.is_ascii_alphabetic() || *b == b'_';
    let before = at.checked_sub(1).and_then(|before| input.get(before)).filter(|b| is_name(b))?;
    // Two strings on two lines are a long text.
    let skip_blanks = |s: &'_ [u8]| s.iter().take_while(|b| **b == b' ').count();
    let behind = input.get(at + 1..)?;
    let behind = behind.get(skip_blanks(behind)..)?;
    let (is_joined, behind) = match behind.split_first()? {
        (b'+' | b'~', rest) => {
            // `'foo' ~ 'bar'` joins two words.
            let is_tight = input.get(at + 1) == behind.first() && !rest.starts_with(b" ");
            (is_tight, rest.get(skip_blanks(rest)..)?)
        }
        _ => (false, behind),
    };
    let next = behind.strip_prefix(&[quote])?.first().filter(|b| is_name(b))?;
    // Two quotes side by side are also an escaped quote: `'it''s'`.
    let has_dunder = || {
        let near = input.get(at.saturating_sub(8)..(at + 12).min(input.len())).unwrap_or(&[]);
        near.windows(2).any(|w| w == b"__")
    };
    (before.is_ascii() && next.is_ascii() && (is_joined || has_dunder())).then_some(at - 1..at + 1)
}

/// The code of FreeMarker and Velocity that stands in no `${…}`.
pub(super) fn has_directive_gadget(input: &[u8], gadgets: &[Range<usize>]) -> bool {
    let behind = |open: &[u8]| input.windows(open.len()).position(|w| w == open);
    let Some(first) = [b"<#assign".as_slice(), b"[#assign", b"#set(", b"#set ("].iter().filter_map(|open| behind(open)).min() else { return false };
    gadgets.iter().any(|gadget| gadget.start > first)
        || input.get(first..).is_some_and(|rest| rest.windows(7).any(|w| w == b".class." || w == b".class)"))
}

/// `{{config}}` as the whole of a value: Flask answers with its keys and passwords.
pub(super) fn asks_for_secrets(input: &[u8]) -> bool {
    let inner = input.trim_ascii().strip_prefix(b"{{").and_then(|rest| rest.strip_suffix(b"}}"));
    inner.is_some_and(|inner| matches!(inner.trim_ascii(), b"config" | b"settings" | b"self" | b"request" | b"handler.settings"))
}

/// A product that shows whether the server computes: `7*7`, `7*'7'`, `(7)*(7)`, `print(7*7)`, `set x=7*7`.
pub(super) fn is_arith_probe(expr: &[u8]) -> bool {
    let expr = expr.strip_prefix(b"set ").and_then(|set| set.iter().position(|b| *b == b'=').and_then(|at| set.get(at + 1..))).unwrap_or(expr);
    let expr = expr.strip_prefix(b"print").unwrap_or(expr);
    // `7*7|int`, but not `6*7|2^4|…`, a list of examples.
    let expr = match expr.iter().position(|b| *b == b'|').and_then(|at| expr.split_at_checked(at)) {
        Some((product, [_, filter @ ..])) if filter.iter().all(u8::is_ascii_alphabetic) => product,
        _ => expr,
    };
    if expr.len() < 3 || expr.len() > 24 { return false; }
    let is_sum = !expr.contains(&b'*');
    // `7+7`, but not `1 + 1` and `+39 02`.
    let sign = if is_sum { b'+' } else { b'*' };
    let operands = expr.split(|b| *b == sign).filter(|part| is_sum || !part.is_empty());
    let (mut count, mut numbers) = (0usize, 0usize);
    for part in operands {
        let is_edge = |b: &u8| !is_sum && (b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'-'));
        let start = part.iter().position(|b| !is_edge(b)).unwrap_or(part.len());
        let end = part.iter().rposition(|b| !is_edge(b)).map_or(start, |at| at + 1);
        let part = part.get(start..end).unwrap_or(&[]);
        let is_number = is_number(part);
        if !is_number && (is_sum || !is_short_string(part)) { return false; }
        count += 1;
        numbers += usize::from(is_number);
    }
    // `5 * 60 * 1000` is a time.
    count >= 2 && numbers >= 1 && (count == 2 || !expr.contains(&b' '))
}

fn is_number(s: &[u8]) -> bool {
    let digits = s.strip_prefix(b"0x").unwrap_or(s);
    (1..=8).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit)
}

/// `'7'` or `"a"`.
fn is_short_string(s: &[u8]) -> bool {
    matches!(s, [open @ (b'\'' | b'"'), text @ .., close] if open == close && (1..=8).contains(&text.len()) && text.iter().all(u8::is_ascii_alphanumeric))
}
