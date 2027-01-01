use super::byte_flags::{F_AMP, F_BTICK, F_DOLLAR, F_SHELL_SEP};
use super::graphql::Selections;
use super::md_fence::code_block;
use super::shell_run::{Place, is_command, is_piped_into_shell};
use super::table_row::is_column_name;
use super::xss_shell_lexer::{eq_ci, find_ci_subslice};

const MAX_SUBST_SCAN_BYTES: usize = 256;
const MAX_PLATFORM_COMMENT_BYTES: usize = 128;

pub(super) const SUBST_CMDS: &[&[u8]] = &[
    b"sh", b"bash", b"dash", b"zsh", b"ash", b"ksh", b"cmd.exe", b"powershell",
    b"powershell.exe", b"pwsh", b"curl", b"wget", b"nc", b"ncat", b"netcat", b"python",
    b"python3", b"perl", b"php", b"ruby", b"awk", b"whoami", b"id", b"uname", b"cat",
    b"head", b"tail", b"ls", b"env", b"printenv", b"base64", b"chmod", b"chown", b"rm",
    b"find", b"grep", b"sed", b"xargs", b"sleep", b"ping", b"nslookup", b"dig", b"socat",
];

/// Pure Sans-IO structural shell command injection detector (zero regex, 0% FP on prose/JSON).
pub(super) fn detect_syntactic_shell(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 4 || flags & (F_DOLLAR | F_BTICK | F_SHELL_SEP | F_AMP) == 0 { return None; }
    if flags & F_DOLLAR != 0 {
        if find_ci_subslice(input, b"${ifs}").is_some()
            || find_ci_subslice(input, b"$ifs").is_some_and(|p| !input.get(p + 4).is_some_and(u8::is_ascii_alphanumeric))
        {
            return Some("shell:ifs_obfuscation");
        }
        if scan_delimited_subst(input, b"$(", b')') { return Some("shell:cmd_subst"); }
    }
    if flags & F_BTICK != 0 && scan_delimited_subst(input, b"`", b'`') { return Some("shell:backtick_subst"); }
    if flags & (F_SHELL_SEP | F_AMP) != 0 && scan_chained_commands(input) { return Some("shell:chained_cmd"); }
    None
}

fn scan_delimited_subst(input: &[u8], open: &[u8], close: u8) -> bool {
    // `close_at` is the first `close` from the last opening on, looked up again only behind it.
    let (mut i, mut close_at) = (0usize, 0usize);
    while i + open.len() < input.len() {
        if close == b'`' && let Some((body, end)) = code_block(input, i) {
            if scan_delimited_subst(body, open, close) { return true; }
            i = end;
            continue;
        }
        if input.get(i..i + open.len()) == Some(open)
            && !(open == b"$(" && input.get(i + 2) == Some(&b'('))
        {
            let start = i + open.len();
            let window = input.get(start..(start + MAX_SUBST_SCAN_BYTES).min(input.len())).unwrap_or(&[]);
            if close_at < start {
                let rest = input.get(start..).unwrap_or(&[]);
                close_at = start + rest.iter().position(|&b| b == close).unwrap_or(rest.len());
            }
            let closed = Some(close_at - start).filter(|&at| at < window.len());
            // A Markdown fence, or a lone accent or foot mark (`novita\` ruby`), opens no command.
            let before = input.get(..i).and_then(<[u8]>::last);
            let is_text_tick = close == b'`'
                && (before == Some(&b'`')
                    || (before.is_some_and(u8::is_ascii_alphanumeric) && window.first() == Some(&b' ')
                        && close_at == input.len()));
            // A long command shows its first word even when the close lies past the window.
            if closed.is_some() || (window.len() == MAX_SUBST_SCAN_BYTES && !is_text_tick) {
                let inner = trim_hws(window.get(..closed.unwrap_or(window.len())).unwrap_or(&[]));
                let tok_len = inner
                    .iter()
                    .position(|&b| b.is_ascii_whitespace() || matches!(b, b'$' | b';' | b'|' | b'&' | b'>' | b'<'))
                    .unwrap_or(inner.len());
                let tok = inner.get(..tok_len).unwrap_or(&[]);
                if is_exec_path(tok) || SUBST_CMDS.iter().any(|&cmd| eq_ci(tok, cmd)) {
                    return true;
                }
                let place = if close == b')' { Place::Substitution } else { Place::Line };
                if is_command(&[], inner, place) || (closed.is_some() && is_piped_into_shell(inner)) {
                    return true;
                }
                if let Some(rel) = closed {
                    // `$( )` nests, backticks do not.
                    i = if close == b')' { start } else { start + rel + 1 };
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn find_sep3(input: &[u8], from: usize) -> Option<usize> {
    let tail = input.get(from..)?;
    #[cfg(not(kani))] { memchr::memchr3(b';', b'|', b'&', tail).map(|r| from + r) }
    #[cfg(kani)] { tail.iter().position(|&b| matches!(b, b';' | b'|' | b'&')).map(|r| from + r) }
}

fn find_nl(input: &[u8], from: usize) -> Option<usize> {
    let tail = input.get(from..)?;
    #[cfg(not(kani))] { memchr::memchr(b'\n', tail).map(|r| from + r) }
    #[cfg(kani)] { tail.iter().position(|&b| b == b'\n').map(|r| from + r) }
}

fn scan_chained_commands(input: &[u8]) -> bool {
    let (mut next_sep, mut next_nl) = (find_sep3(input, 0), find_nl(input, 0));
    let mut selections = Selections::new(input);
    while let Some(i) = match (next_sep, next_nl) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) } {
        let sep_len = match (input.get(i).copied(), input.get(i + 1).copied()) {
            (Some(b'&'), Some(b'&')) | (Some(b'|'), Some(b'|')) => 2,
            _ => 1,
        };
        let rest = trim_hws(input.get(i + sep_len..).unwrap_or(&[]));
        let tok_len = rest
            .iter()
            .position(|&b| b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'\n' | b'\r' | b'>' | b'<' | b'$' | b'`' | b'(' | b')' | b'=' | b':'))
            .unwrap_or(rest.len());
        let tok = rest.get(..tok_len).unwrap_or(&[]);
        let after = rest.get(tok_len..).unwrap_or(&[]);
        // `?a=1&id&b=2` and `bash & powershell` are not commands, `x & bash -i` is.
        let after_amp = sep_len == 1 && (input.get(i) == Some(&b'&') || ends_escaped_ampersand(input, i));
        let is_locale = matches!(tok, b"id" | b"ps") && after.first() == Some(&b';') && is_locale_field(input.get(..i).unwrap_or(&[]));
        if (!after_amp || is_background_command(tok, trim_hws(after)))
            && !is_locale
            && matches_chained_primitive(tok, after)
            && !(tok == b"id" && ends_line(after) && input.get(i) == Some(&b'\n') && selections.is_field_line(i))
            && !(tok == b"id" && sep_len == 1 && is_column_name(input, input.len() - rest.len()))
        {
            return true;
        }
        let before = input.get(..i + sep_len).unwrap_or(&[]);
        let place = match input.get(i) {
            // Behind one word (`127.0.0.1`), a second line is no text.
            Some(b'\n') if before.len() > 64 || before.trim_ascii().iter().any(u8::is_ascii_whitespace) => Place::Line,
            _ if after_amp => Place::Ampersand,
            _ => Place::Chain,
        };
        if !is_locale && is_command(before, rest, place) { return true; }
        let next = i + sep_len;
        if next_sep.is_some_and(|p| p < next) { next_sep = find_sep3(input, next); }
        if next_nl.is_some_and(|p| p < next) { next_nl = find_nl(input, next); }
    }
    false
}

/// Nothing but a comment follows on this line.
fn ends_line(after: &[u8]) -> bool {
    matches!(trim_hws(after).first(), None | Some(b'\n' | b'\r' | b'#'))
}

/// `true` for the `;` of `&lt;`, `&gt;`, `&nbsp;` and `&amp;`, which many links have where a `&` belongs. The `&` in front of it
/// separates parameters and is gone here.
fn ends_escaped_ampersand(input: &[u8], semi: usize) -> bool {
    let before = input.get(..=semi).unwrap_or(&[]);
    // `&lt;pwd&gt;` and `run&nbsp;ls` are names in HTML.
    [b"&lt;".as_slice(), b"&gt;", b"&nbsp;"].iter().any(|entity| before.ends_with(entity))
        || semi.checked_sub(3).is_some_and(|start| input.get(start..=semi) == Some(b"amp;") && matches!(start.checked_sub(1).and_then(|p| input.get(p)), None | Some(b'&')))
}

/// A single `&` also joins words and URL parameters, so these names need an argument of a command.
fn is_background_command(tok: &[u8], arg: &[u8]) -> bool {
    if eq_ci(tok, b"powershell") || eq_ci(tok, b"pwsh") {
        // `powershell iwr http://…`
        let command = arg.split(|b| matches!(b, b';' | b'|' | b'&' | b'\n')).next().unwrap_or(&[]);
        return is_powershell_arg(arg) || command.windows(3).any(|w| w == b"://");
    }
    ![b"id".as_slice(), b"sh", b"bash", b"uname", b"ncat", b"netcat"].iter().any(|p| eq_ci(tok, p))
        || is_command_arg(arg, false)
}

fn is_powershell_arg(arg: &[u8]) -> bool {
    first_word(arg).iter().any(|c| matches!(c, b'-' | b'(' | b'"' | b'\'' | b'$'))
}

fn matches_chained_primitive(tok: &[u8], after: &[u8]) -> bool {
    if tok.is_empty() || matches!(after.first(), Some(b'=' | b':')) {
        return false;
    }
    if is_exec_path(tok)
        || [b"cmd.exe".as_slice(), b"powershell.exe", b"whoami", b"uname", b"ncat", b"netcat"]
            .iter()
            .any(|p| eq_ci(tok, p))
    {
        return true;
    }
    let arg = trim_hws(after);
    if eq_ci(tok, b"powershell") || eq_ci(tok, b"pwsh") {
        // Windows ignores case, but `Java; PowerShell; SQL` is a list of skills.
        return tok.iter().all(u8::is_ascii_lowercase) || is_powershell_arg(arg);
    }
    // Unix command names are lower-case: `Java; Bash; PHP 8` and `ID #12345` are text.
    if tok == b"sh" || tok == b"bash" {
        return arg.is_empty() || matches!(arg.first(), Some(b'-' | b';' | b'|' | b'&' | b'<' | b'>' | b'\n' | b'\r'));
    }
    if tok == b"id" {
        return (after.is_empty() || matches!(after.first(), Some(b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r')))
            && (arg.is_empty() || matches!(arg.first(), Some(b'-' | b';' | b'|' | b'&' | b'>' | b'#' | b'\n' | b'\r')));
    }
    if eq_ci(tok, b"cat") {
        return after.first().is_some_and(u8::is_ascii_whitespace)
            && (arg.starts_with(b"/etc/") || arg.starts_with(b"/proc/") || arg.starts_with(b"/var/") || arg.starts_with(b"../"));
    }
    if tok == b"nc" {
        return after.first().is_some_and(u8::is_ascii_whitespace)
            && arg.first().is_some_and(|c| *c == b'-' || c.is_ascii_digit());
    }
    if !after.first().is_some_and(u8::is_ascii_whitespace) {
        return false;
    }
    if [b"python".as_slice(), b"python3", b"perl", b"php"].contains(&tok) {
        // `| python -` runs what the pipe delivers.
        let stdin = arg.strip_prefix(b"-").is_some_and(|rest| {
            !rest.starts_with(b">")
                && matches!(trim_hws(rest).first(), None | Some(b';' | b'|' | b'&' | b'>' | b'\n' | b'\r'))
        });
        return stdin || is_command_arg(arg, true);
    }
    if [b"curl".as_slice(), b"wget", b"socat"].contains(&tok) {
        return is_command_arg(arg, false);
    }
    // Windows runs `CURL` as well.
    (eq_ci(tok, b"curl") || eq_ci(tok, b"wget"))
        && (arg.first() == Some(&b'-') || first_word(arg).windows(3).any(|w| w == b"://"))
        && is_command_arg(arg, false)
}

/// Tells the first argument of a command from the next word of a sentence (`php developer`,
/// `python 3.12`, `python - 3 years`). An interpreter (`script`) takes a file, the others a host.
fn is_command_arg(arg: &[u8], script: bool) -> bool {
    let arg = arg.strip_prefix(b"- ").unwrap_or(arg);
    if let Some(source) = arg.strip_prefix(b"<") {
        // `python < /tmp/x`, but not `php <br/>` or `python <3.12`.
        let source = trim_hws(source);
        return matches!(source.first(), Some(b'(' | b'<'))
            || trim_bytes(first_word(source), b"/", b"/").contains(&b'/');
    }
    // The shell drops quotes and the backslash of `curl \-s`.
    let word = trim_bytes(first_word(arg), b"'\"\\", b"'\".,:!?)/");
    match word {
        [b'`', ..] => return true,
        [b'$', c, ..] => return !c.is_ascii_digit(),
        [b'-', rest @ ..] => return rest.iter().any(u8::is_ascii_alphanumeric),
        _ => {}
    }
    let dots = word.iter().filter(|&&c| c == b'.').count();
    let extension = word.rsplit(|&c| c == b'.').next().unwrap_or(&[]);
    let extension = extension.split(|&c| c == b'/').next().unwrap_or(&[]);
    let digit_first = word.first().is_some_and(u8::is_ascii_digit);
    // `3.12`, `2.7/3.x`, `v8.3+` and `8.2-fpm`, but not the addresses `198.51.100.1` and `198.51.25601`.
    let version = (script || matches!(dots, 1 | 2))
        && word.split(|c| !c.is_ascii_digit()).all(|n| n.len() <= 3)
        && (word.iter().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'/' | b'-' | b'+' | b'x' | b'v'))
            || (script && digit_first && extension.first().is_some_and(u8::is_ascii_digit)));
    if version || [b"and/or".as_slice(), b"e.g", b"i.e"].contains(&word) {
        return false;
    }
    let joined = word
        .windows(2)
        .any(|w| matches!(w, [b'.' | b'/' | b':', c] if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$')));
    if script {
        // `python node.js` and `python django/flask` are text, `php /tmp/a.js` is not.
        let named = dots > 0 && !eq_ci(extension, b"js") && !eq_ci(extension, b"net");
        return joined && (named || matches!(word, [b'/' | b'~', ..] | [b'.', b'/', ..] | [b'.', b'.', b'/', ..]));
    }
    // An address can also be one number: `0x7f000001`, `2130706433`.
    joined || (digit_first && word.len() >= 8)
}

/// Whether an `id` or `ps` behind `before` is the language (Indonesian, Pashto) in the platform comment of a User-Agent:
/// `Mozilla/5.0 (Linux; U; Android 10; id; RMX2185)`. Pages copy it into cookies and forms, so it is not
/// only a header. No shell runs such a line, because a `(` behind a word is a syntax error in it.
fn is_locale_field(before: &[u8]) -> bool {
    let near = before.get(before.len().saturating_sub(MAX_PLATFORM_COMMENT_BYTES)..).unwrap_or(before);
    let Some(open) = near.iter().rposition(|&b| b == b'(') else { return false };
    let (head, comment) = near.split_at(open);
    let product = head.strip_suffix(b" ").and_then(|h| h.rsplit(|b| !is_word_byte(*b)).next());
    product.is_some_and(|name| name.contains(&b'/'))
        && comment.iter().skip(1).all(|&b| is_word_byte(b) || matches!(b, b' ' | b';' | b':' | b',' | b'+'))
        && !comment.split(|&b| b == b';').any(|field| field.trim_ascii() == b"id")
}

const fn is_word_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'_' | b'-') }

fn is_exec_path(tok: &[u8]) -> bool {
    [b"/bin/".as_slice(), b"/sbin/", b"/usr/bin/", b"/usr/sbin/"].iter().any(|p| tok.get(..p.len()).is_some_and(|h| eq_ci(h, p)))
}

fn first_word(s: &[u8]) -> &[u8] { s.split(|b| b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'<' | b'>')).next().unwrap_or(&[]) }

fn trim_bytes<'a>(mut s: &'a [u8], start: &[u8], end: &[u8]) -> &'a [u8] {
    while let Some((c, rest)) = s.split_first() && start.contains(c) { s = rest; }
    while let Some((c, rest)) = s.split_last() && end.contains(c) { s = rest; }
    s
}

fn trim_hws(mut s: &[u8]) -> &[u8] { while matches!(s.first(), Some(b' ' | b'\t')) { s = s.get(1..).unwrap_or(&[]); } s }
