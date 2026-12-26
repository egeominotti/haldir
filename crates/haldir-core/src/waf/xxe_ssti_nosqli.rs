use super::template_expr::Expressions;
use super::xss_shell_lexer::find_ci_subslice;

const NOSQL_OPERATORS: &[&[u8]] = &[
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
];

const SSTI_GADGETS: &[&[u8]] = &[
    b"__class__",
    b"__mro__",
    b"__subclasses__",
    b"__globals__",
    b"__builtins__",
    b"__import__",
    b"__init__",
    b"cycler.",
    b"joiner.",
    b"lipsum.",
    b"namespace.",
    b"request.application",
    b"config.items",
    b"_self.env",
    b"registerundefinedfiltercallback",
    b"|attr(",
    b"t(java.",
    b"java.lang.runtime",
    b"processbuilder",
    b"freemarker.template.utility",
    b"getruntime(",
    b"class.forname",
    b"io.popen",
    b"system(",
    b"file.read",
];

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
pub(super) fn detect_syntactic_xxe(input: &[u8]) -> Option<&'static str> {
    if input.len() < 10 || !input.contains(&b'<') {
        return None;
    }
    for decl in after_each(input, b"<!entity").map(|tail| until_unquoted(tail, b"<>")) {
        if find_ci_subslice(decl, b"system").is_some()
            || find_ci_subslice(decl, b"public").is_some()
            || trim_ws(decl).starts_with(b"%")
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
    after_each(input, b"<xi:include")
        .any(|tail| find_ci_subslice(until_unquoted(tail, b"<>"), b"href=").is_some())
        .then_some("xxe:xinclude")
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
pub(super) fn detect_syntactic_ssti(input: &[u8]) -> Option<&'static str> {
    if input.len() < 6 {
        return None;
    }
    const PAIRS: &[(&[u8], &[u8])] = &[
        (b"{{", b"}}"),
        (b"{%", b"%}"),
        (b"${", b"}"),
        (b"#{", b"}"),
        (b"<%=", b"%>"),
        (b"<%", b"%>"),
    ];
    let has_gadget = |e: &[u8]| SSTI_GADGETS.iter().any(|g| find_ci_subslice(e, g).is_some());
    let mut long = has_gadget(input).then(|| Expressions::new(input));
    for &(open, close) in PAIRS {
        let mut i = 0usize;
        while i + open.len() < input.len() {
            let Some(rel_open) = find_subslice(input.get(i..).unwrap_or(&[]), open) else {
                break;
            };
            let start = i + rel_open + open.len();
            let rest = input.get(start..).unwrap_or(&[]);
            let found_close = find_subslice(rest, close);
            let expr = trim_ws(rest.get(..found_close.unwrap_or(rest.len())).unwrap_or(&[]));
            if long.is_some() && has_gadget(expr) {
                return Some("ssti:template_gadget");
            }
            // Without a close here there is none for a later opening either.
            let Some(rel_close) = found_close else { break };
            // ERB and JSP end at the first `%>`, even in a string.
            if close != b"%>" && let Some(long) = &mut long
                && long.any_past(rest, (open, close), rel_close, has_gadget)
            {
                return Some("ssti:template_gadget");
            }
            // The first opening can be plain text or part of a comment: `{# {{ #}{{7*7}}`.
            let last_open = expr.windows(open.len()).rposition(|w| w == open);
            let inner = last_open.map_or(expr, |p| trim_ws(expr.get(p + open.len()..).unwrap_or(&[])));
            if is_tight_template_arith_probe(inner) {
                return Some("ssti:arith_probe");
            }
            let imports_os = |e: &[u8]| e.len() <= MAX_IMPORT_LEN
                && [b"import".as_slice(), b"os"].iter().all(|w| find_ci_subslice(e, w).is_some());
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
            let inner = trim_ws(decoded_key.get(start..i).unwrap_or(&[]));
            // As a JSON key `$type` is ordinary (.NET, AT Protocol), so only parameters count.
            if NOSQL_OPERATORS.contains(&inner) || inner == b"$type" {
                return Some("nosqli:bracket_operator");
            }
        }
    }
    if NOSQL_OPERATORS.contains(&decoded_key) {
        return Some("nosqli:bare_operator");
    }
    None
}

/// Detects inline JSON-encoded NoSQL operator payloads inside string/query values
/// (e.g. `{"$ne": null}`, `{"$regex": ".*"}`, `{"$where": "sleep(5000)"}`).
pub(super) fn detect_syntactic_nosqli_value(input: &[u8]) -> Option<&'static str> {
    if input.len() < 7 || !input.contains(&b'$') || !input.contains(&b'{') {
        return None;
    }
    for &op in NOSQL_OPERATORS {
        let mut search_from = 0usize;
        while let Some(rel) = find_subslice(input.get(search_from..).unwrap_or(&[]), op) {
            let pos = search_from + rel;
            let before = input.get(..pos).unwrap_or(&[]);
            let after = input.get(pos + op.len()..).unwrap_or(&[]).trim_ascii_start();
            let quoted_key = before.last().is_some_and(|&c| c == b'"' || c == b'\'')
                && after.first().is_some_and(|&c| c == b'"' || c == b'\'')
                && after.get(1..).unwrap_or(&[]).trim_ascii_start().starts_with(b":");
            let unquoted_key = before.last().is_some_and(|&c| c == b'{' || c == b',' || c.is_ascii_whitespace())
                && after.starts_with(b":");
            if quoted_key || unquoted_key {
                return Some("nosqli:json_operator");
            }
            search_from = pos + op.len();
        }
    }
    None
}

fn is_tight_template_arith_probe(expr: &[u8]) -> bool {
    if expr.len() < 3 || expr.len() > 24 {
        return false;
    }
    let Some(op_idx) = expr.iter().position(|&b| b == b'*') else {
        return false;
    };
    let lhs = trim_ws(expr.get(..op_idx).unwrap_or(&[]));
    let rhs = trim_ws(expr.get(op_idx + 1..).unwrap_or(&[]));
    is_small_num_or_quoted_num(lhs) && is_small_num_or_quoted_num(rhs)
}

fn is_small_num_or_quoted_num(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 8 {
        return false;
    }
    let inner = if s.len() >= 3
        && ((s.first() == Some(&b'\'') && s.last() == Some(&b'\''))
            || (s.first() == Some(&b'"') && s.last() == Some(&b'"')))
    {
        s.get(1..s.len() - 1).unwrap_or(&[])
    } else {
        s
    };
    !inner.is_empty() && inner.iter().all(u8::is_ascii_digit)
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while s.first().is_some_and(u8::is_ascii_whitespace) {
        s = s.get(1..).unwrap_or(&[]);
    }
    while s.last().is_some_and(u8::is_ascii_whitespace) {
        s = s.get(..s.len() - 1).unwrap_or(&[]);
    }
    s
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
