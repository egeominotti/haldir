//! Edits single keys of `haldir.toml` as text, so that the operator's comments and layout stay.

use std::fmt::Write as _;

use crate::error::CliError;

/// Sets `updates` in table `section` of `doc`, replacing keys that exist and adding the others.
/// The caller validates the result.
pub(crate) fn upsert_toml_section(doc: &str, section: &str, updates: &[(&str, String)]) -> String {
    let lines: Vec<&str> = doc.lines().collect();
    let Some(sec_idx) = lines.iter().position(|l| table_header(l) == Some(section)) else {
        let mut out = doc.to_owned();
        if !out.ends_with('\n') { out.push('\n'); }
        let _ = writeln!(out, "\n[{section}]");
        for (k, v) in updates { let _ = writeln!(out, "{k} = {v}"); }
        return out;
    };

    let sec_end = lines
        .iter()
        .enumerate()
        .skip(sec_idx + 1)
        .find(|(_, l)| table_header(l).is_some())
        .map_or(lines.len(), |(idx, _)| idx);

    let mut applied = vec![false; updates.len()];
    let mut out_lines: Vec<String> = lines[..=sec_idx].iter().map(|s| (*s).to_owned()).collect();
    let mut i = sec_idx + 1;
    while i < sec_end {
        let trimmed = lines[i].trim();
        let matched = updates.iter().enumerate().find(|(_, (k, _))| matches_toml_key(trimmed, k));
        if let Some((u_idx, (k, v))) = matched {
            if !applied[u_idx] {
                out_lines.push(format!("{k} = {v}"));
                applied[u_idx] = true;
            }
            let mut depth = bracket_delta(lines[i]);
            i += 1;
            while depth > 0 && i < sec_end {
                depth += bracket_delta(lines[i]);
                i += 1;
            }
        } else {
            out_lines.push(lines[i].to_owned());
            i += 1;
        }
    }

    let mut trailing_blanks = Vec::new();
    while out_lines.last().is_some_and(|l| l.trim().is_empty()) && out_lines.len() > sec_idx + 1 {
        if let Some(blank) = out_lines.pop() { trailing_blanks.push(blank); }
    }
    for (idx, (k, v)) in updates.iter().enumerate() {
        if !applied[idx] { out_lines.push(format!("{k} = {v}")); }
    }
    out_lines.extend(trailing_blanks);
    out_lines.extend(lines[sec_end..].iter().map(|s| (*s).to_owned()));
    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

/// Name of the table that `line` opens. `[http]`, `[ http ]`, `["http"]` and `[http] # comment` all
/// open `http`. An array of tables (`[[name]]`) gives a name that no plain table can have.
fn table_header(line: &str) -> Option<&str> {
    let inner = line.trim().strip_prefix('[')?;
    let (name, rest) = inner.split_once(if inner.starts_with('[') { "]]" } else { "]" })?;
    let rest = rest.trim_start();
    (rest.is_empty() || rest.starts_with('#')).then(|| name.trim().trim_matches(['"', '\'']))
}

fn matches_toml_key(trimmed: &str, key: &str) -> bool {
    trimmed.strip_prefix(key).is_some_and(|rest| {
        let r = rest.trim_start();
        r.starts_with('=')
    })
}

fn bracket_delta(line: &str) -> i32 {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for ch in line.chars() {
        if in_str {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
            continue;
        }
        match ch {
            '#' => break,
            '"' => in_str = true,
            '[' => depth += 1,
            ']' => depth -= 1,
            _ => {}
        }
    }
    depth
}

pub(crate) fn toml_str(val: &str) -> Result<String, CliError> { Ok(serde_json::to_string(val)?) }
pub(crate) fn toml_str_array(vals: &[String]) -> Result<String, CliError> { Ok(serde_json::to_string(vals)?) }

#[cfg(test)]
mod tests {
    use haldir_core::HaldirConfig;

    use super::*;

    #[test]
    fn a_table_header_is_recognised_however_it_is_written() {
        for line in ["[http]", "  [http]  ", "[ http ]", "[\"http\"]", "['http']", "[http] # a [note]", "[http]#x"] {
            assert_eq!(table_header(line), Some("http"), "{line}");
        }
        for line in ["", "# [http]", "http = 1", "urls = [", "\"a\", ]", "[http", "[\"a\"],"] {
            assert_eq!(table_header(line), None, "{line}");
        }
        for line in ["[[http]]", "[[ http ]] # c", "[http.sub]"] {
            assert!(table_header(line).is_some_and(|name| name != "http"), "{line}");
        }
    }

    #[test]
    fn keys_go_into_their_own_table_and_everything_else_stays() {
        let doc = "# top\n[http] # data plane\n# keep\nlisten_addr = \"127.0.0.1:18080\"\npeer_allowed_cidrs = [ # old\n  \"10.0.0.1/32\",\n]\n\n[ssh] # honeypot\nenabled = false\n\n[ enforce ]\npeer_timeout_ms = 900\n";
        let http = [("peer_allowed_cidrs", "[\"10.0.0.2/32\"]".to_owned()), ("peer_listen_addr", "\"127.0.0.1:19092\"".to_owned())];
        let patched = upsert_toml_section(doc, "http", &http);
        let patched = upsert_toml_section(&patched, "enforce", &[("peer_secret_env", "\"S\"".to_owned())]);
        assert_eq!(
            patched,
            "# top\n[http] # data plane\n# keep\nlisten_addr = \"127.0.0.1:18080\"\npeer_allowed_cidrs = [\"10.0.0.2/32\"]\npeer_listen_addr = \"127.0.0.1:19092\"\n\n[ssh] # honeypot\nenabled = false\n\n[ enforce ]\npeer_timeout_ms = 900\npeer_secret_env = \"S\"\n"
        );
        let cfg = HaldirConfig::from_toml(&patched).expect("valid");
        assert_eq!(cfg.http.peer_listen_addr.as_deref(), Some("127.0.0.1:19092"));
        assert_eq!((cfg.ssh.enabled, cfg.enforce.peer_timeout_ms), (false, 900));

        // A table that does not exist yet is added at the end.
        let added = upsert_toml_section("mode = \"forward_auth\"", "enforce", &[("peer_timeout_ms", "5".to_owned())]);
        assert_eq!(added, "mode = \"forward_auth\"\n\n[enforce]\npeer_timeout_ms = 5\n");
    }
}
