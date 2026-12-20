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

const MAX_EXPR_LEN: usize = 512;

/// Pure Sans-IO XML/XXE structural detector (zero regex, linear-time, panic-free).
pub(super) fn detect_syntactic_xxe(input: &[u8]) -> Option<&'static str> {
    if input.len() < 10 || !input.contains(&b'<') {
        return None;
    }
    if let Some(pos) = find_ci_subslice(input, b"<!entity") {
        let tail = input.get(pos + 8..input.len().min(pos + 512)).unwrap_or(&[]);
        if find_ci_subslice(tail, b"system").is_some()
            || find_ci_subslice(tail, b"public").is_some()
            || trim_ws(tail).starts_with(b"%")
            || XXE_SCHEMES.iter().any(|s| find_ci_subslice(tail, s).is_some())
        {
            return Some("xxe:entity_decl");
        }
    }
    if let Some(pos) = find_ci_subslice(input, b"<!doctype") {
        let tail = input.get(pos + 9..input.len().min(pos + 512)).unwrap_or(&[]);
        if find_ci_subslice(tail, b"<!entity").is_some() {
            return Some("xxe:doctype_entity");
        }
        if (find_ci_subslice(tail, b"system").is_some()
            || find_ci_subslice(tail, b"public").is_some())
            && XXE_SCHEMES.iter().any(|s| find_ci_subslice(tail, s).is_some())
        {
            return Some("xxe:doctype_external");
        }
    }
    if let Some(pos) = find_ci_subslice(input, b"xi:include") {
        let tail = input.get(pos + 10..input.len().min(pos + 256)).unwrap_or(&[]);
        if find_ci_subslice(tail, b"href=").is_some() {
            return Some("xxe:xinclude");
        }
    }
    None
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
    for &(open, close) in PAIRS {
        let mut i = 0usize;
        while i + open.len() < input.len() {
            let Some(rel_open) = find_subslice(input.get(i..).unwrap_or(&[]), open) else {
                break;
            };
            let start = i + rel_open + open.len();
            let search_end = (start + MAX_EXPR_LEN).min(input.len());
            let Some(rel_close) = find_subslice(input.get(start..search_end).unwrap_or(&[]), close)
            else {
                i = start;
                continue;
            };
            let expr = trim_ws(input.get(start..start + rel_close).unwrap_or(&[]));
            if SSTI_GADGETS.iter().any(|g| find_ci_subslice(expr, g).is_some()) {
                return Some("ssti:template_gadget");
            }
            if is_tight_template_arith_probe(expr) {
                return Some("ssti:arith_probe");
            }
            if open == b"{%" && find_ci_subslice(expr, b"import").is_some()
                && find_ci_subslice(expr, b"os").is_some()
            {
                return Some("ssti:template_gadget");
            }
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
    let mut i = 0usize;
    while i < decoded_key.len() {
        if decoded_key.get(i) == Some(&b'[') {
            let start = i + 1;
            if let Some(rel) = decoded_key.get(start..).and_then(|s| s.iter().position(|&b| b == b']')) {
                let inner = trim_ws(decoded_key.get(start..start + rel).unwrap_or(&[]));
                if NOSQL_OPERATORS.contains(&inner) {
                    return Some("nosqli:bracket_operator");
                }
                i = start + rel + 1;
                continue;
            }
        }
        i += 1;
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
            let after = trim_ws(input.get(pos + op.len()..).unwrap_or(&[]));
            let quoted_key = before.last().is_some_and(|&c| c == b'"' || c == b'\'')
                && after.first().is_some_and(|&c| c == b'"' || c == b'\'')
                && trim_ws(after.get(1..).unwrap_or(&[])).starts_with(b":");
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

fn find_ci_subslice(haystack: &[u8], lower_needle: &[u8]) -> Option<usize> {
    if lower_needle.is_empty() || haystack.len() < lower_needle.len() {
        return None;
    }
    (0..=haystack.len() - lower_needle.len()).find(|&i| {
        haystack.get(i..i + lower_needle.len()).is_some_and(|w| {
            w.iter()
                .zip(lower_needle)
                .all(|(x, y)| x.to_ascii_lowercase() == *y)
        })
    })
}
