use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::look::{FG, SUBTLE, bold, wrap};

const KEYS: [(&str, &str); 13] = [
    ("Enter", "open the story of the selected attacker or ban; a double click does the same"),
    ("↑ ↓  j k", "move, also with the wheel; PgUp and PgDn by ten, g and G to the ends"),
    ("/", "search addresses and what they touched; Esc ends the search"),
    ("b", "all bans in force, also older than a day, of networks and from other nodes"),
    ("t", "totals since the daemon started, all notes, and where the data comes from"),
    ("u", "lift a ban. You see the reason first, and only y lifts it"),
    ("x", "send again what your firewall or a service did not take"),
    ("e", "export bans, attackers and counters to a file only you can read"),
    ("Space", "pause and go on"),
    ("r", "refresh now; in the demo: play it again"),
    ("Esc", "one step back"),
    ("?", "this page"),
    ("q", "quit"),
];

const WORDS: [(&str, &str); 6] = [
    ("trap", "something Haldir put on the site for attackers: a hidden link, a page or a key that nobody uses"),
    ("event", "one contact with a trap, or one request that looked like an attack"),
    ("banned", "every request is refused until the ban ends"),
    ("fake pages", "the attacker gets endless invented pages instead of your site"),
    ("only watched", "shadow_mode is on, or the rule only records: nobody is stopped"),
    ("new", "touched a trap after your last visit"),
];

pub(crate) fn help_lines(width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(" KEYS", bold(SUBTLE)))];
    lines.extend(KEYS.iter().flat_map(|(key, text)| entry(key, text, width)));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(" WORDS", bold(SUBTLE))));
    lines.extend(WORDS.iter().flat_map(|(word, text)| entry(word, text, width)));
    lines.push(Line::from(""));
    lines.push(Line::from(" All times are UTC, as in the log."));
    lines
}

fn entry(name: &str, text: &str, width: usize) -> Vec<Line<'static>> {
    const NAME_WIDTH: usize = 14;
    let parts = wrap(text, width.saturating_sub(NAME_WIDTH + 4)).into_iter().enumerate();
    parts
        .map(|(n, part)| {
            let name = if n == 0 { name } else { "" };
            Line::from(vec![
                Span::styled(format!("   {name:<NAME_WIDTH$}"), bold(FG)),
                Span::styled(part, Style::default()),
            ])
        })
        .collect()
}
