//! What Haldir adds to `robots.txt`: a trap for those who go where the file tells them not to, and a rule that keeps all others out
//! of every trap, wherever its link stands.

/// Adds the path of `trap` to the group for all crawlers, and the prefix of all traps to every group: a crawler with a group of its
/// own reads no other (RFC 9309). Tokens change every minute and crawlers keep the file for up to a day, so only the prefix holds.
///
/// The lines go in front of the first rule of a group. There they count for crawlers that take the first rule that fits instead of
/// the longest, too, and they never come between the names of a group and its rules, which would tear the group apart.
pub(crate) fn add_trap_rules(site: &str, trap: &str) -> String {
    let prefix = trap.rsplit_once('/').map_or(trap, |(prefix, _)| prefix);
    let everyone = format!("Disallow: {trap}\nDisallow: {prefix}/\n");
    let named = format!("Disallow: {prefix}/\n");
    let mut out = String::with_capacity(site.len() + 2 * everyone.len());
    // Whether the names read last, still without a rule, include `*`.
    let mut names: Option<bool> = None;
    let mut for_everyone = false;
    for line in site.split_inclusive('\n') {
        if line.trim_start_matches('\u{feff}').trim().is_empty() {
            if let Some(all) = names.take() {
                out.push_str(if all { &everyone } else { &named });
                for_everyone |= all;
            }
        } else {
            match field(line) {
                Some((name, value)) if name.eq_ignore_ascii_case("user-agent") => {
                    names = Some(names == Some(true) || value == "*");
                }
                Some((name, _))
                    if name.eq_ignore_ascii_case("allow")
                        || name.eq_ignore_ascii_case("disallow") =>
                {
                    if let Some(all) = names.take() {
                        out.push_str(if all { &everyone } else { &named });
                        for_everyone |= all;
                    }
                }
                _ => {}
            }
        }
        out.push_str(line);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if let Some(all) = names {
        out.push_str(if all { &everyone } else { &named });
        for_everyone |= all;
    }
    if !for_everyone {
        out.push_str(if out.is_empty() { "User-agent: *\n" } else { "\nUser-agent: *\n" });
        out.push_str(&everyone);
    }
    out
}

/// The name and the value of a line, without its comment.
fn field(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.trim_start_matches('\u{feff}').split('#').next()?.split_once(':')?;
    Some((name.trim(), value.trim()))
}
