use super::byte_flags::{F_HASH, F_LBRACE, F_LT};
use super::template_expr::Expressions;
use super::template_gadgets::{asks_for_secrets, gadgets_in, has_directive_gadget, is_arith_probe};
use super::xss_shell_lexer::{eq_ci, find_ci_subslice};

pub(super) const NOSQL_OPERATORS: &[&[u8]] = &[
    b"$ne",
    b"$gt",
    b"$gte",
    b"$lt",
    b"$lte",
    b"$nin",
    b"$regex",
    b"$where",
    b"$exists",
    b"$expr",
    b"$function",
    b"$accumulator",
    b"$elemMatch",
    b"$or",
    b"$and",
    b"$nor",
    b"$in",
    b"$not",
    b"$mod",
    b"$jsonSchema",
    b"$bitsAllClear",
    b"$bitsAllSet",
    b"$bitsAnyClear",
    b"$bitsAnySet",
    b"$lookup",
    b"$unionWith",
];

/// Operators that are ordinary keys in JSON (`$type` in .NET and the AT Protocol, `$text`, `$size`), so they
/// count only in the name of a parameter: `password[$size]=8`.
const PARAMETER_OPERATORS: &[&[u8]] = &[b"$type", b"$size", b"$all", b"$text", b"$rand", b"$sampleRate", b"$comment", b"$options"];

const XXE_SCHEMES: &[&[u8]] = &[
    b"file://",
    b"php://",
    b"expect://",
    b"gopher://",
    b"http://",
    b"https://",
    b"ftp://",
    b"jar://",
    b"netdoc://",
];

/// Longest `{% ... %}` statement searched for the words `import` and `os`, common in longer text.
const MAX_IMPORT_LEN: usize = 512;

/// Pure Sans-IO XML/XXE structural detector (zero regex, linear-time, panic-free).
pub(super) fn detect_syntactic_xxe(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 10 || flags & F_LT == 0 {
        return None;
    }
    for decl in after_each(input, b"<!entity").map(|tail| until_unquoted(tail, b"<>")) {
        if find_ci_subslice(decl, b"system").is_some()
            || find_ci_subslice(decl, b"public").is_some()
            || decl.trim_ascii().starts_with(b"%")
            || XXE_SCHEMES.iter().any(|s| find_ci_subslice(decl, s).is_some())
        {
            return Some("xxe:entity_decl");
        }
    }
    let mut searched_subset = false;
    for tail in after_each(input, b"<!doctype") {
        let external_id = until_unquoted(tail, b"<>[");
        // Comments and values in an internal subset can hold `]>`, so any later entity counts.
        if !searched_subset && tail.get(external_id.len()) == Some(&b'[') {
            if find_ci_subslice(tail, b"<!entity").is_some() {
                return Some("xxe:doctype_entity");
            }
            searched_subset = true;
        }
        if (find_ci_subslice(external_id, b"system").is_some()
            || find_ci_subslice(external_id, b"public").is_some())
            && XXE_SCHEMES.iter().any(|s| find_ci_subslice(external_id, s).is_some())
            && !names_only_w3c_dtds(external_id)
        {
            return Some("xxe:doctype_external");
        }
    }
    // Any prefix will do, or none, as long as the document names the namespace.
    let is_named = find_ci_subslice(input, b"2001/xinclude").is_some();
    after_each(input, b"<").any(|tag| {
        let len = tag.iter().position(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>' | b'<')).unwrap_or(tag.len());
        let (name, attributes) = tag.split_at(len);
        let is_include = eq_ci(name, b"xi:include") || (is_named && name.rsplit(|b| *b == b':').next().is_some_and(|local| eq_ci(local, b"include")));
        is_include && find_ci_subslice(until_unquoted(attributes, b"<>"), b"href").is_some()
    }).then_some("xxe:xinclude")
}

/// What follows each occurrence of `lower_needle`, to the end of the input.
fn after_each<'a>(input: &'a [u8], lower_needle: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = input;
    std::iter::from_fn(move || {
        rest = rest.get(find_ci_subslice(rest, lower_needle)? + lower_needle.len()..)?;
        Some(rest)
    })
}

/// Cuts `s` at the first `stops` byte outside quotes. With `<` among the stops, reading from every
/// `<!entity` stays linear: at most two unfinished quotes (`'` and `"`) can overlap at any point.
fn until_unquoted<'a>(s: &'a [u8], stops: &[u8]) -> &'a [u8] {
    let mut quote = None;
    let end = s.iter().position(|b| match quote {
        Some(q) => {
            if *b == q { quote = None; }
            false
        }
        None => {
            if matches!(b, b'"' | b'\'') { quote = Some(*b); }
            stops.contains(b)
        }
    });
    s.get(..end.unwrap_or(s.len())).unwrap_or(s)
}

/// SVG and XHTML files name their public DTD at `www.w3.org`; loading it gives an attacker nothing.
fn names_only_w3c_dtds(external_id: &[u8]) -> bool {
    let count = |p: &[u8]| external_id.windows(p.len()).filter(|w| w.eq_ignore_ascii_case(p)).count();
    count(b"://")
        == count(b"\"http://www.w3.org/") + count(b"'http://www.w3.org/")
            + count(b"\"https://www.w3.org/") + count(b"'https://www.w3.org/")
}

/// Pure Sans-IO Server-Side Template Injection detector (Jinja2/Twig/SpEL/Freemarker/ERB).
///
/// Requires both template delimiters AND either a known server-side execution gadget or
/// a tight arithmetic probe (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`) so benign
/// mustache/template placeholders (`{{user_name}}`, `${order_id}`) never false-positive.
pub(super) fn detect_syntactic_ssti(input: &[u8], flags: u16) -> Option<&'static str> {
    // Without an opening from `PAIRS` nothing below can match, and looking for gadgets is slow.
    let is_open = |w: &[u8]| matches!(w, [b'{', b'{' | b'%'] | [b'$' | b'#' | b'*', b'{'] | [b'<', b'%' | b'#'] | [b'[', b'#'] | [b'#', b's']);
    if input.len() < 6 || flags & (F_LBRACE | F_LT | F_HASH) == 0 || !input.windows(2).any(is_open) {
        return None;
    }
    const PAIRS: &[(&[u8], &[u8])] = &[
        (b"{{", b"}}"),
        (b"{%", b"%}"),
        (b"${", b"}"),
        (b"#{", b"}"),
        (b"*{", b"}"),
        (b"<%=", b"%>"),
        (b"<%", b"%>"),
    ];
    // Expressions overlap, so each gadget is looked up once and not in every expression again.
    let gadgets = gadgets_in(input);
    if asks_for_secrets(input) || has_directive_gadget(input, &gadgets) { return Some("ssti:template_gadget"); }
    let has_gadget = |from: usize, to: usize| {
        let inside = gadgets.get(gadgets.partition_point(|g| g.start < from)..).unwrap_or(&[]);
        inside.iter().take_while(|g| g.start < to).any(|g| g.end <= to)
    };
    let mut long = (!gadgets.is_empty()).then(|| Expressions::new(input));
    for &(open, close) in PAIRS {
        let mut i = 0usize;
        while i + open.len() < input.len() {
            let Some(rel_open) = find_subslice(input.get(i..).unwrap_or(&[]), open) else {
                break;
            };
            let start = i + rel_open + open.len();
            let rest = input.get(start..).unwrap_or(&[]);
            let found_close = find_subslice(rest, close);
            let expr = rest.get(..found_close.unwrap_or(rest.len())).unwrap_or(&[]).trim_ascii();
            if has_gadget(start, found_close.map_or(input.len(), |len| start + len)) {
                return Some("ssti:template_gadget");
            }
            // Without a close here there is none for a later opening either.
            let Some(rel_close) = found_close else { break };
            // ERB and JSP end at the first `%>`, even in a string.
            if close != b"%>" && let Some(long) = &mut long
                && long.any_past(rest, (open, close), rel_close, |e| has_gadget(start + e.start, start + e.end))
            {
                return Some("ssti:template_gadget");
            }
            // The first opening can be plain text or part of a comment: `{# {{ #}{{7*7}}`.
            let last_open = expr.windows(open.len()).rposition(|w| w == open);
            let inner = last_open.map_or(expr, |p| expr.get(p + open.len()..).unwrap_or(&[]).trim_ascii());
            if is_arith_probe(inner) {
                return Some("ssti:arith_probe");
            }
            let imports_os = |e: &[u8]| e.len() <= MAX_IMPORT_LEN
                && find_ci_subslice(e, b"import").is_some()
                // `macros` is no module, `posix` is another name of `os`.
                && e.split(|b| !b.is_ascii_alphanumeric() && *b != b'_').map(|word| word.strip_prefix(b"_").unwrap_or(word))
                    .any(|word| eq_ci(word, b"os") || word.get(..5).is_some_and(|w| eq_ci(w, b"posix")));
            if open == b"{%" && (imports_os(expr) || imports_os(inner)) { return Some("ssti:template_gadget"); }
            i = start + rel_close + close.len();
        }
    }
    None
}

/// Checks whether a JSON object key is a MongoDB/NoSQL query/execution operator.
///
/// Benign JSON Schema keywords (`$schema`, `$id`, `$ref`, `$defs`, `$comment`) are excluded.
pub(super) fn is_nosql_operator_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.first() != Some(&b'$') {
        return false;
    }
    NOSQL_OPERATORS.contains(&bytes)
}

/// Detects NoSQL operator injection in URL query/form parameter keys (e.g. `user[$ne]`,
/// `filter[$where]`, `price[$gt]`).
pub(super) fn detect_nosqli_param_key(decoded_key: &[u8]) -> Option<&'static str> {
    if !decoded_key.contains(&b'$') {
        return None;
    }
    let mut open = None;
    for (i, &b) in decoded_key.iter().enumerate() {
        if b == b'[' {
            open = Some(i + 1);
        } else if b == b']' && let Some(start) = open.take() {
            let inner = decoded_key.get(start..i).unwrap_or(&[]).trim_ascii();
            if NOSQL_OPERATORS.contains(&inner) || PARAMETER_OPERATORS.contains(&inner) {
                return Some("nosqli:bracket_operator");
            }
        }
    }
    // `$where=…` and `$jsonSchema[type]=…`
    let name = decoded_key.split(|b| *b == b'[').next().unwrap_or(decoded_key);
    if NOSQL_OPERATORS.contains(&name) {
        return Some("nosqli:bare_operator");
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
