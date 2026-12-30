use super::access::{ENTER, PASSWORDS, READ};
use super::budget::ScanBudget;
use super::charset::CharSet;
use super::overlay::{EffectiveKind, effective_kind};
use super::parser::Word;
use super::path::normalize_vfs_path;
use super::tree::list_children;
use super::{MAX_VFS_INODES, VirtualFs};

/// Names that the patterns of one command may expand to. A pattern beyond it stays as typed.
const MAX_GLOB_OPERANDS: usize = 2 * MAX_VFS_INODES;

/// `find` predicates whose argument is a pattern of its own.
const FIND_PATTERN_PREDICATES: &[&str] = &["-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"];

enum Piece {
    Star,
    Any,
    Char(char),
    Set(CharSet),
}

/// Filename pattern with `*`, `?`, `[...]` and `\x`, matched without recursion.
pub(super) struct Glob {
    pieces: Vec<Piece>,
}

impl Glob {
    pub(super) fn new(pattern: &str) -> Self {
        let chars: Vec<char> = pattern.chars().collect();
        let mut pieces = Vec::with_capacity(chars.len());
        let mut brackets = true;
        let mut idx = 0usize;
        while let Some(&ch) = chars.get(idx) {
            idx = idx.saturating_add(1);
            let rest = chars.get(idx..).unwrap_or(&[]);
            pieces.push(match ch {
                '*' => Piece::Star,
                '?' => Piece::Any,
                '\\' if !rest.is_empty() => {
                    idx = idx.saturating_add(1);
                    Piece::Char(rest.first().copied().unwrap_or(ch))
                }
                '[' if brackets => match CharSet::parse(rest, &['!', '^'], true) {
                    Some((set, used)) => {
                        idx = idx.saturating_add(used);
                        Piece::Set(set)
                    }
                    None => {
                        // No later bracket is closed either; do not search for its end again.
                        brackets = false;
                        Piece::Char(ch)
                    }
                },
                other => Piece::Char(other),
            });
        }
        Self { pieces }
    }

    /// The text this pattern stands for if it has no wildcard.
    fn literal(&self) -> Option<String> {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Char(ch) => Some(*ch),
                _ => None,
            })
            .collect()
    }

    pub(super) fn matches(&self, text: &str, budget: &mut ScanBudget) -> bool {
        let mut rest = text;
        let mut idx = 0usize;
        // Where to go on if the text after the last `*` does not match: one character later.
        let mut retry: Option<(usize, &str)> = None;
        while budget.spend(1) {
            let mut chars = rest.chars();
            let next = chars.next();
            let matched = match (self.pieces.get(idx), next) {
                (None, None) => return true,
                (Some(Piece::Star), _) => {
                    idx = idx.saturating_add(1);
                    retry = Some((idx, rest));
                    continue;
                }
                (Some(Piece::Any), Some(_)) => true,
                (Some(Piece::Char(want)), Some(ch)) => *want == ch,
                (Some(Piece::Set(set)), Some(ch)) => set.contains(ch, false),
                _ => false,
            };
            if matched {
                idx = idx.saturating_add(1);
                rest = chars.as_str();
                continue;
            }
            let Some((piece, from)) = retry else {
                return false;
            };
            let mut chars = from.chars();
            if chars.next().is_none() {
                return false;
            }
            (idx, rest) = (piece, chars.as_str());
            retry = Some((piece, rest));
        }
        false
    }
}

impl VirtualFs {
    /// Expands the unquoted filename patterns among the words of a command, as bash does: sorted,
    /// hidden names only for a pattern with a leading dot, and unchanged if nothing matches.
    pub(super) fn expand_words(
        &self,
        cwd: &str,
        words: &[Word],
        budget: &mut ScanBudget,
    ) -> Vec<String> {
        let is_find = words.first().is_some_and(|word| word.text == "find");
        let mut out: Vec<String> = Vec::with_capacity(words.len());
        let mut expanded = 0usize;
        for (idx, word) in words.iter().enumerate() {
            let previous = out.last().map_or("", String::as_str);
            let own_pattern = is_find && FIND_PATTERN_PREDICATES.contains(&previous);
            if let Some(pattern) = word.pattern.as_deref().filter(|_| idx > 0 && !own_pattern) {
                let names = self.expand_pattern(cwd, pattern, budget);
                let total = expanded.saturating_add(names.len());
                if !names.is_empty() && total <= MAX_GLOB_OPERANDS {
                    expanded = total;
                    out.extend(names);
                    continue;
                }
            }
            out.push(word.text.clone());
        }
        out
    }

    fn expand_pattern(&self, cwd: &str, pattern: &str, budget: &mut ScanBudget) -> Vec<String> {
        let start = if pattern.starts_with('/') { "/" } else { cwd };
        // Each match so far as typed, and the path it names.
        let mut found = vec![(String::new(), start.to_owned())];
        let mut segments = pattern.split('/').peekable();
        while let Some(segment) = segments.next() {
            let is_last = segments.peek().is_none();
            let glob = Glob::new(segment);
            let literal = glob.literal();
            let mut next = Vec::new();
            for (typed, dir) in found {
                // Every segment copies the name typed so far, also an empty one as in `*//`, and
                // once for each name found.
                if !budget.visit(&typed) {
                    return Vec::new();
                }
                let mut add = |name: &str, path: String, kind, budget: &mut ScanBudget| {
                    if !budget.spend(typed.len().saturating_add(path.len())) {
                        return;
                    }
                    if is_last {
                        next.push((format!("{typed}{name}"), path));
                    } else if kind == EffectiveKind::Dir {
                        next.push((format!("{typed}{name}/"), path));
                    }
                };
                let needed = if literal.is_some() { ENTER } else { READ };
                match literal.as_deref() {
                    _ if !self.may(&dir, EffectiveKind::Dir, needed) => {}
                    Some("") => add("", dir, EffectiveKind::Dir, budget),
                    Some(name) => {
                        if let Ok(path) = normalize_vfs_path(&dir, name)
                            && let Some(kind) = effective_kind(&self.base, &self.overlay, &path)
                        {
                            add(name, path, kind, budget);
                        }
                    }
                    None => {
                        for (name, kind) in list_children(&self.base, &self.overlay, &dir, budget) {
                            if name.starts_with('.') && !segment.starts_with('.') {
                                continue;
                            }
                            if glob.matches(&name, budget)
                                && let Ok(path) = normalize_vfs_path(&dir, &name)
                                && (path != PASSWORDS || segment.starts_with('s'))
                            {
                                add(&name, path, kind, budget);
                            }
                        }
                    }
                }
                if next.len() > MAX_GLOB_OPERANDS {
                    return Vec::new();
                }
            }
            found = next;
        }
        if budget.is_spent() {
            return Vec::new();
        }
        found.into_iter().map(|(typed, _)| typed).collect()
    }
}
