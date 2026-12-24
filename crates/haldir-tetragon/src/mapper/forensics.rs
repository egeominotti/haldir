use std::fmt::Write as _;

const MAX_NAME_CHARS: usize = 64;
const MAX_PATH_CHARS: usize = 160;

/// Forensic process metadata captured from a Tetragon `process_kprobe` or `process_lsm` event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessForensics {
    pub binary: Option<String>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    /// Kernel function that matched, e.g. `security_bprm_check`: one policy holds many rules.
    pub hook: Option<String>,
    /// First path or peer address among the hook's arguments.
    pub target: Option<String>,
}

impl ProcessForensics {
    /// Formats populated forensic fields as a concise space-separated tag for audit records.
    ///
    /// Paths are chosen by whoever runs the process, so every value is reduced to printable
    /// ASCII without the characters that structure the tag, and cut to a fixed length.
    pub fn format_summary(&self) -> Option<String> {
        if *self == Self::default() {
            return None;
        }
        let mut out = String::with_capacity(128);
        if let Some(hook) = self.hook.as_deref().filter(|h| !h.is_empty()) {
            push_field(&mut out, "hook", hook, MAX_NAME_CHARS);
        }
        match self.binary.as_deref().filter(|b| !b.is_empty()) {
            Some(binary) => push_field(&mut out, "binary", binary, MAX_PATH_CHARS),
            // Tetragon sends only the pid of a process that was already running when it started.
            None if self.pid.is_some() => push_field(&mut out, "binary", "unknown", MAX_NAME_CHARS),
            None => {}
        }
        if let Some(pid) = self.pid {
            push_field(&mut out, "pid", &pid.to_string(), MAX_NAME_CHARS);
        }
        if let Some(uid) = self.uid {
            push_field(&mut out, "uid", &uid.to_string(), MAX_NAME_CHARS);
        }
        if let Some(target) = self.target.as_deref().filter(|t| !t.is_empty()) {
            push_field(&mut out, "target", target, MAX_PATH_CHARS);
        }
        (!out.is_empty()).then_some(out)
    }

    /// `rule=<name>` followed by [`ProcessForensics::format_summary`].
    pub(crate) fn describe(&self, rule: &str) -> String {
        let mut out = String::with_capacity(192);
        push_field(&mut out, "rule", rule, MAX_NAME_CHARS);
        if let Some(summary) = self.format_summary() {
            out.push(' ');
            out.push_str(&summary);
        }
        out
    }
}

fn push_field(out: &mut String, name: &str, raw: &str, max_chars: usize) {
    if !out.is_empty() {
        out.push(' ');
    }
    let _ = write!(out, "{name}=");
    // Keep the end of a long path: the file name says more than the first directories.
    let skip = match raw.chars().count() {
        len if len > max_chars => {
            out.push_str("...");
            len - max_chars + 3
        }
        _ => 0,
    };
    out.extend(raw.chars().skip(skip).map(|c| match c {
        '(' | ')' | '=' | '"' | '\'' | '\\' | '<' | '>' | '&' | '`' => '_',
        c if c.is_ascii_graphic() => c,
        _ => '_',
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_and_overlong_values_cannot_forge_or_bloat_the_tag() {
        let f = ProcessForensics {
            binary: Some("/tmp/x uid=0)\n\u{202e}<b>".to_owned()),
            pid: Some(7),
            target: Some(format!("/{}/evil.php", "a".repeat(5_000))),
            ..ProcessForensics::default()
        };
        let tag = f.describe("r\u{0}ule");
        assert!(tag.starts_with("rule=r_ule binary=/tmp/x_uid_0____b_ pid=7 target=..."), "{tag}");
        assert!(tag.ends_with("/evil.php") && tag.len() < 300, "{tag}");
        assert_eq!(tag.matches("uid=").count(), 0);
    }

    #[test]
    fn a_process_known_only_by_pid_says_so() {
        let f = ProcessForensics { pid: Some(812), ..ProcessForensics::default() };
        assert_eq!(f.describe("haldir-anti-rce"), "rule=haldir-anti-rce binary=unknown pid=812");
        assert_eq!(ProcessForensics::default().format_summary(), None);
    }
}
