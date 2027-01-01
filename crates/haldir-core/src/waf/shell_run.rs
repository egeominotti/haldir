//! Whether what follows a separator is a command that an attacker would run, or the next words of a text.

use super::shell_words::{Command, is_match};

/// How far back the value of a variable is looked for.
const MAX_ASSIGNMENT_BYTES: usize = 96;

/// Length of the longest name below, `systeminfo`.
const MAX_NAME_BYTES: usize = 10;

/// Commands that run the command in their arguments.
const WRAPPERS: &[&[u8]] = &[
    b"sudo", b"doas", b"env", b"nohup", b"command", b"exec", b"eval", b"time", b"nice", b"timeout", b"busybox", b"xargs",
    b"setsid", b"stdbuf", b"builtin",
];

/// Commands that show or change a file named in their arguments.
const FILE_CMDS: &[&[u8]] = &[
    b"cat", b"tac", b"nl", b"less", b"more", b"head", b"tail", b"sort", b"uniq", b"cut", b"dd", b"strings", b"paste", b"rev",
    b"cp", b"mv", b"ln", b"rm", b"tee", b"base64", b"base32", b"xxd", b"od", b"hexdump", b"awk", b"gawk", b"mawk", b"sed",
    b"grep", b"egrep", b"fgrep", b"zgrep", b"find", b"ls", b"dir", b"diff", b"comm", b"wc", b"stat", b"tar", b"zip", b"gzip",
    b"echo", b"printf", b"touch", b"chmod", b"chown", b"curl", b"wget", b"python", b"python3", b"perl", b"php", b"ruby",
    b"source", b".", b"bat", b"vi", b"vim", b"ed", b"scp", b"rsync", b"openssl", b"iconv", b"fold", b"fmt", b"pr", b"expand",
];

/// Commands that tell something about the machine without any argument.
#[cfg(test)]
const INFO_CMDS: &[&[u8]] = &[
    b"id", b"whoami", b"uname", b"ls", b"pwd", b"ps", b"df", b"printenv", b"ifconfig", b"ipconfig", b"netstat", b"lsof",
    b"systeminfo", b"tasklist", b"hostname", b"env",
];

/// Commands that are only looked for behind a name that is hidden.
#[cfg(test)]
const OTHER_CMDS: &[&[u8]] = &[
    b"sh", b"bash", b"dash", b"zsh", b"ash", b"ksh", b"nc", b"ncat", b"netcat", b"socat", b"ping", b"sleep", b"nslookup",
    b"dig", b"host", b"kill", b"reboot", b"shutdown", b"mkfifo", b"crontab", b"useradd", b"passwd", b"ip", b"ss", b"who",
    b"telnet", b"ssh", b"node", b"lua", b"date", b"done",
];

/// Of [`FILE_CMDS`], those that are also words of a text: `more in /etc/hosts`.
const WORDS: &[&[u8]] = &[b"less", b"more", b"head", b"sort", b"cut", b"find", b"touch", b"source", b"php", b"python", b"ruby", b"perl", b"stat", b"fold", b"echo"];

/// Files that nobody but an attacker reads in passing.
const ACCOUNTS: &[&[u8]] = &[b"/etc/passwd", b"/etc/shadow"];

/// Files that wildcards are meant to reach.
const TARGETS: &[&[u8]] = &[
    b"/etc/passwd", b"/etc/shadow", b"/etc/hosts", b"/etc/group", b"/etc/issue", b"/etc/hostname", b"/etc/os-release",
    b"/etc/crontab", b"/etc/sudoers", b"/proc/self/environ", b"/proc/version", b"/proc/self/cmdline",
];

/// Where a command stands.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// Behind `;`, `|`, `||` or `&&`.
    Chain,
    /// In `$(…)`.
    Substitution,
    /// Behind a single `&`, which also separates parameters.
    Ampersand,
    /// On a line of its own, or in backticks, which Markdown puts around any name.
    Line,
}

/// Whether `rest`, the text at `place`, starts with a command of an attack.
pub(super) fn is_command(before: &[u8], rest: &[u8], mut place: Place) -> bool {
    if place == Place::Chain && (runs_output(rest) || runs_variable(before, rest)) { return true; }
    if !may_be_command(rest) { return false; }
    let command = Command::read(rest);
    let mut words = command.words();
    let Some(mut name) = words.next() else { return false };
    if let Some(program) = program_of_path(name) {
        if name.iter().any(|b| matches!(b, b'?' | b'*')) || command.is_hidden { return true; }
        name = program;
    }
    // `;\nc = 2` is a line break of JSON, `;\nc -e /bin/sh` is not.
    if matches!(rest, [b'\\', b'n' | b'r' | b't', ..]) && !words.clone().next().is_some_and(|word| word.iter().any(u8::is_ascii_alphanumeric)) {
        place = Place::Line;
    } else if command.is_hidden && is_known(name) && !matches!(name, b"dd" | b"ss" | b"ln") {
        // `\d\d` and `\s\s` are parts of a regular expression, `\ln` is a logarithm.
        return true;
    }
    if command.is_quoted { return false; }
    let mut is_wrapped = false;
    while WRAPPERS.contains(&name) {
        // `timeout -k 1 5s id`, `env A=1 id`, `sudo -u root id`
        let mut is_value = false;
        let inner = words.find(|w| {
            let is_skipped = is_value || w.starts_with(b"-") || is_duration(w) || w.contains(&b'=');
            is_value = matches!(*w, b"-u" | b"-g");
            !is_skipped
        });
        let Some(inner) = inner else { break };
        // `command id` and `time id` are also names of fields.
        is_wrapped |= !matches!(name, b"command" | b"time");
        name = inner;
    }
    let is_file_command = FILE_CMDS.contains(&name) && {
        let is_name = |w: &[u8]| w.iter().all(u8::is_ascii_lowercase);
        words.clone().take_while(|w| !is_secret_file(w)).filter(|w| is_name(w)).count() <= if WORDS.contains(&name) { 0 } else { 2 }
    };
    if is_file_command && words.clone().any(|w| ACCOUNTS.iter().any(|path| w.ends_with(path))) { return true; }
    if place == Place::Line { return false; }
    if command.words().any(|w| matches!(w, [b'<' | b'>', ..]) && is_secret_file(w)) { return true; }
    if is_file_command && words.clone().any(is_secret_file) { return true; }
    if matches!(command.end, Some(b'(')) { return false; }
    // `id > /tmp/x` is `id`.
    let mut args = words.filter(|w| !matches!(w, [b'>', b'/' | b'>', ..]) && !w.starts_with(b"</dev/"));
    let Some(first) = args.next() else {
        // `(pdf|eps|ps)`
        let is_bracket_of_text = command.end == Some(b')') && before.ends_with(b"|") && !before.ends_with(b"||");
        return match name {
            b"id" | b"whoami" | b"uname" | b"hostname" | b"env" => is_wrapped || command.is_grouped || command.is_redirected || is_closed_by_quote(&command, rest),
            b"pwd" => place == Place::Chain && command.end != Some(b')') && !is_one_of_several(before, rest, name),
            b"ls" | b"ps" | b"df" | b"printenv" | b"ifconfig" | b"netstat" => place != Place::Ampersand && !is_bracket_of_text && !is_one_of_several(before, rest, name),
            _ => false,
        };
    };
    if is_in_entities(before, rest) { return false; }
    match name {
        b"ls" | b"dir" => is_option_or_path(first) && args.all(is_option_or_path),
        b"ps" => first == b"aux" || is_option(first),
        b"id" | b"whoami" | b"uname" | b"hostname" | b"env" | b"pwd" | b"df" | b"netstat" | b"ifconfig" | b"ss" => is_option(first) && args.all(is_option_or_path),
        b"ip" => matches!(first, b"a" | b"addr" | b"route" | b"r") && args.next().is_none(),
        b"sleep" => is_duration(first) && args.next().is_none(),
        b"ping" | b"nslookup" | b"dig" if first.contains(&b'.') => first.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) && !first.ends_with(b"."),
        b"rm" | b"ping" => is_option(first),
        b"touch" => first.starts_with(b"/"),
        _ => false,
    }
}

/// `json|text|ps|xml` and `ts || ls || rs` are names, `x|ls|cat` is not, and `&quot;ls&quot;` is a quotation.
fn is_one_of_several(before: &[u8], rest: &[u8], name: &[u8]) -> bool {
    let after = rest.get(name.len()..).unwrap_or(&[]).trim_ascii_start();
    let pipes = after.iter().take_while(|b| matches!(b, b'|' | b' ')).count();
    let next = after.get(pipes..).unwrap_or(&[]);
    let word = next.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
    let next = next.get(..word).unwrap_or(&[]);
    // `.map(|ls| ls.len())` names an argument.
    let is_argument = || next == name || matches!(before, [.., b'(' | b'{', b'|']);
    (after.starts_with(b"|") && before.ends_with(b"|") && (!is_known(next) || is_argument())) || ends_list(before, name) || is_in_entities(before, rest)
}

/// `pdf|eps|` and `name;email;`: two names, and nothing else between the separators. Behind a `;` that is only
/// enough for `pwd` and `ps`, which are heads of columns.
fn ends_list(before: &[u8], name: &[u8]) -> bool {
    let Some((separator, names)) = before.split_last().filter(|(separator, _)| matches!(separator, b'|' | b';')) else { return false };
    if *separator == b';' && !matches!(name, b"pwd" | b"ps") { return false; }
    let mut names = names.rsplit(|b| b == separator);
    let is_name = |name: &&[u8]| (2..=24).contains(&name.len()) && name.iter().all(|b| b.is_ascii_alphabetic() || *b == b'_') && !is_known(name);
    names.next().is_some_and(|name| is_name(&name)) && names.next().is_some_and(|name| is_name(&name))
}

/// `&quot;ls -l&quot;`: the `;` in front belongs to an entity of HTML, and the same one follows.
fn is_in_entities(before: &[u8], rest: &[u8]) -> bool {
    [b"&quot".as_slice(), b"&#39", b"&#34", b"&#x27", b"&apos"].iter().any(|entity| {
        before.strip_suffix(b";").is_some_and(|before| before.ends_with(entity))
            && rest.iter().position(|b| *b == b'&').is_some_and(|at| rest.get(at..).is_some_and(|end| end.starts_with(entity)))
    })
}

/// `echo aWQ= | base64 -d | sh`
pub(super) fn is_piped_into_shell(command: &[u8]) -> bool {
    let mut parts = command.rsplit(|b| *b == b'|');
    parts.next().is_some_and(|last| [b"sh".as_slice(), b"bash", b"dash", b"zsh"].contains(&last.trim_ascii()))
        && parts.next().is_some_and(|source| source.trim_ascii().contains(&b' '))
}

/// `1";id"` and `1';id;'`: what follows the quote is the rest of the command of the application.
fn is_closed_by_quote(command: &Command, rest: &[u8]) -> bool {
    matches!(command.end, Some(b'\'' | b'"')) && command.words().count() == 1
        && rest.iter().position(|b| Some(*b) == command.end).and_then(|at| rest.get(at + 1)).is_none_or(|b| matches!(b, b';' | b'#'))
}

/// `$(echo id)` and `` `echo id` `` where a command stands: it runs what `echo` says.
fn runs_output(rest: &[u8]) -> bool {
    let inner = rest.strip_prefix(b"$(").or_else(|| rest.strip_prefix(b"`")).unwrap_or(&[]).trim_ascii_start();
    [b"echo ".as_slice(), b"printf "].iter().any(|name| inner.starts_with(name))
}

/// `a=i;b=d;$a$b`: the command is a variable that was set just before.
fn runs_variable(before: &[u8], rest: &[u8]) -> bool {
    let Some(name) = rest.strip_prefix(b"$") else { return false };
    let len = name.iter().take(16).take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
    let Some(name) = name.get(..len).filter(|name| name.first().is_some_and(|b| !b.is_ascii_digit())) else { return false };
    let near = before.get(before.len().saturating_sub(MAX_ASSIGNMENT_BYTES)..).unwrap_or(before);
    near.split(|b| matches!(b, b';' | b'|' | b'&' | b'\n' | b'"' | b'\'')).skip(1)
        .any(|part| part.trim_ascii_start().strip_prefix(name).is_some_and(|value| matches!(value, [b'=', c, ..] if !matches!(c, b' ' | b'=' | b'$'))))
}

/// Most texts are told apart by the first byte behind a separator, or by the word that starts there.
fn may_be_command(rest: &[u8]) -> bool {
    let len = rest.iter().take(16).take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit()).count();
    let (word, after) = rest.split_at_checked(len).unwrap_or((rest, &[]));
    let next = after.get(1).copied().unwrap_or(0);
    match after.first() {
        None | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b')' | b'#' | b'<' | b'>') if !word.is_empty() => is_known(word),
        Some(b'\'' | b'"' | b'\\' | b'$') => word.is_empty() || all_names().any(|name| name.starts_with(word)),
        // Not the `<p>`, `//` and `/*` that start so many lines.
        Some(b'<') => [b"</etc/".as_slice(), b"</proc/", b"</root/", b"< /"].iter().any(|path| after.starts_with(path)),
        Some(b'/') if word.is_empty() => next.is_ascii_lowercase() || next == b'?',
        Some(b'.') if word.is_empty() => next == b' ',
        Some(b'{' | b'(') => word.is_empty(),
        _ => false,
    }
}

/// Strictly sorted union of `INFO_CMDS`, `FILE_CMDS`, `OTHER_CMDS`, and `WRAPPERS` for O(log N) lookup.
const KNOWN_CMDS_SORTED: &[&[u8]] = &[
    b".", b"ash", b"awk", b"base32", b"base64", b"bash", b"bat", b"builtin", b"busybox", b"cat",
    b"chmod", b"chown", b"comm", b"command", b"cp", b"crontab", b"curl", b"cut", b"dash", b"date",
    b"dd", b"df", b"diff", b"dig", b"dir", b"doas", b"done", b"echo", b"ed", b"egrep", b"env",
    b"eval", b"exec", b"expand", b"fgrep", b"find", b"fmt", b"fold", b"gawk", b"grep", b"gzip",
    b"head", b"hexdump", b"host", b"hostname", b"iconv", b"id", b"ifconfig", b"ip", b"ipconfig",
    b"kill", b"ksh", b"less", b"ln", b"ls", b"lsof", b"lua", b"mawk", b"mkfifo", b"more", b"mv",
    b"nc", b"ncat", b"netcat", b"netstat", b"nice", b"nl", b"node", b"nohup", b"nslookup", b"od",
    b"openssl", b"passwd", b"paste", b"perl", b"php", b"ping", b"pr", b"printenv", b"printf", b"ps",
    b"pwd", b"python", b"python3", b"reboot", b"rev", b"rm", b"rsync", b"ruby", b"scp", b"sed",
    b"setsid", b"sh", b"shutdown", b"sleep", b"socat", b"sort", b"source", b"ss", b"ssh", b"stat",
    b"stdbuf", b"strings", b"sudo", b"systeminfo", b"tac", b"tail", b"tar", b"tasklist", b"tee",
    b"telnet", b"time", b"timeout", b"touch", b"uname", b"uniq", b"useradd", b"vi", b"vim", b"wc",
    b"wget", b"who", b"whoami", b"xargs", b"xxd", b"zgrep", b"zip", b"zsh",
];

fn all_names() -> impl Iterator<Item = &'static [u8]> {
    KNOWN_CMDS_SORTED.iter().copied()
}

fn is_known(word: &[u8]) -> bool {
    (1..=MAX_NAME_BYTES).contains(&word.len()) && KNOWN_CMDS_SORTED.binary_search(&word).is_ok()
}

/// The program that a path names: `cat` of `/bin/cat`, `/usr/b*/cat` and `/???/c?t`.
fn program_of_path(path: &[u8]) -> Option<&'static [u8]> {
    let slash = path.iter().rposition(|b| *b == b'/')?;
    let (dir, file) = path.split_at_checked(slash)?;
    let file = file.get(1..).filter(|file| file.iter().any(u8::is_ascii_lowercase))?;
    [b"/bin".as_slice(), b"/usr/bin", b"/usr/local/bin", b"/sbin", b"/usr/sbin"].iter().find(|known| is_match(dir, known))?;
    all_names().find(|name| is_match(file, name))
}

fn is_secret_file(word: &[u8]) -> bool {
    let word = word.strip_prefix(b"<").or_else(|| word.strip_prefix(b">")).or_else(|| word.strip_prefix(b"if=")).or_else(|| word.strip_prefix(b"file://")).unwrap_or(word);
    if word.iter().any(|b| matches!(b, b'?' | b'*')) {
        return word.starts_with(b"/") && word.iter().any(u8::is_ascii_lowercase) && TARGETS.iter().any(|path| is_match(word, path));
    }
    let mut parts = word.split(|b| *b == b'/').filter(|part| !matches!(*part, b"" | b"." | b".."));
    (word.starts_with(b"/") || word.starts_with(b"../"))
        && matches!(parts.next(), Some(b"etc" | b"proc" | b"root"))
        && parts.next().is_some()
}

fn is_option(word: &[u8]) -> bool {
    word.starts_with(b"-") && word.iter().any(u8::is_ascii_alphanumeric)
}

fn is_option_or_path(word: &[u8]) -> bool {
    is_option(word) || word.starts_with(b"/") || word.starts_with(b".")
}

/// `5`, `0.5` or `10s`.
fn is_duration(word: &[u8]) -> bool {
    let digits = word.strip_suffix(b"s").unwrap_or(word);
    digits.iter().any(u8::is_ascii_digit) && digits.iter().all(|b| b.is_ascii_digit() || *b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_cmds_sorted_matches_exact_union() {
        let mut expected: Vec<&[u8]> = [INFO_CMDS, FILE_CMDS, OTHER_CMDS, WRAPPERS]
            .into_iter().flatten().copied().collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(KNOWN_CMDS_SORTED, expected.as_slice());
        assert!(KNOWN_CMDS_SORTED.windows(2).all(|w| w[0] < w[1]));
    }
}
