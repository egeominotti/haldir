use super::budget::ScanBudget;
use super::regex_compile::{Compiler, Inst};
use super::regex_parse::{Assertion, Node, Syntax, parse_regex};

/// Steps of the pattern matcher that cost as much as looking at one byte.
const STEPS_PER_UNIT: usize = 2;
/// Charge for each search for a plain text in a line, on top of the bytes looked at. Otherwise a
/// file of empty lines would be free, however many patterns there are.
const SEARCH_COST: usize = 4;

/// Options of `grep` that change what a pattern matches.
#[derive(Default, Clone, Copy)]
pub(super) struct MatchOptions {
    pub(super) ignore_case: bool,
    pub(super) whole_word: bool,
    pub(super) whole_line: bool,
}

/// Finds a pattern in a line. Pattern positions are tracked in parallel instead of by
/// backtracking, so the time is at most the length of the line times that of the pattern.
pub(super) struct Matcher {
    ignore_case: bool,
    /// The patterns, if all of them are plain text. `program` is not used then.
    literals: Option<Vec<String>>,
    program: Vec<Inst>,
    /// For each instruction the last step at which it was reached.
    reached: Vec<usize>,
    step: usize,
    unpaid_steps: usize,
    /// Working memory of `follow`.
    pending: Vec<usize>,
}

/// A pattern position and the byte offset at which its match started.
type Thread = (usize, usize);

impl Matcher {
    /// Compiling is paid for from `budget`, and fails if that runs out.
    pub(super) fn new(
        patterns: &[String],
        syntax: Syntax,
        options: MatchOptions,
        budget: &mut ScanBudget,
    ) -> Result<Self, &'static str> {
        let nodes: Vec<Node> = patterns
            .iter()
            .map(|pattern| parse_regex(pattern, syntax))
            .collect::<Result<_, _>>()?;
        let mut matcher = Self {
            ignore_case: options.ignore_case,
            literals: None,
            program: Vec::new(),
            reached: Vec::new(),
            step: 0,
            unpaid_steps: 0,
            pending: Vec::new(),
        };
        if !options.whole_word && !options.whole_line {
            matcher.literals = nodes
                .iter()
                .map(|node| literal(node, options.ignore_case))
                .collect();
        }
        if matcher.literals.is_none() {
            let mut whole = Vec::new();
            if options.whole_line {
                whole.push(Node::Assert(Assertion::LineStart));
            } else if options.whole_word {
                whole.push(Node::Assert(Assertion::NoWordBefore));
            }
            whole.push(Node::Alternate(nodes));
            if options.whole_line {
                whole.push(Node::Assert(Assertion::LineEnd));
            } else if options.whole_word {
                whole.push(Node::Assert(Assertion::NoWordAfter));
            }
            matcher.program = Compiler::compile(&Node::Concat(whole), budget)?;
            matcher.reached = vec![0; matcher.program.len()];
        }
        Ok(matcher)
    }

    /// Returns the byte range of the leftmost, then longest, match that starts at or after `from`.
    /// Also returns `None` if `budget` runs out.
    pub(super) fn find(
        &mut self,
        line: &str,
        from: usize,
        budget: &mut ScanBudget,
    ) -> Option<(usize, usize)> {
        let text = line.get(from..)?;
        if let Some(literals) = &self.literals {
            // One pass over the line is paid for with the content of the file.
            let passes = literals.len().saturating_sub(usize::from(from == 0));
            let searches = literals.len().saturating_mul(SEARCH_COST);
            if !budget.spend(text.len().saturating_mul(passes).saturating_add(searches)) {
                return None;
            }
            let folded = self.ignore_case.then(|| text.to_ascii_lowercase());
            let text = folded.as_deref().unwrap_or(text);
            // `find` first reads the whole word, so one that cannot fit in the line is left out.
            let found = literals
                .iter()
                .filter(|word| word.len() <= text.len())
                .filter_map(|word| Some((text.find(word.as_str())?, word.len())));
            let (start, len) = found.min_by_key(|(start, len)| (*start, usize::MAX - len))?;
            let start = from.saturating_add(start);
            return Some((start, start.saturating_add(len)));
        }

        let mut best: Option<Thread> = None;
        let mut threads: Vec<Thread> = Vec::new();
        let mut previous: Vec<Thread> = Vec::new();
        let mut before = line.get(..from)?.chars().next_back();
        let mut chars = text.chars().peekable();
        let mut at = from;
        self.step = self.step.saturating_add(1);
        loop {
            let after = chars.peek().copied();
            if best.is_none() && self.follow(&mut threads, (0, at), before, after) {
                best = Some((at, at));
            }
            let units = self.unpaid_steps / STEPS_PER_UNIT;
            self.unpaid_steps %= STEPS_PER_UNIT;
            if !budget.spend(units) {
                return None;
            }
            let Some(ch) = chars
                .next()
                .filter(|_| !threads.is_empty() || best.is_none())
            else {
                return best;
            };
            at = at.saturating_add(ch.len_utf8());
            self.step = self.step.saturating_add(1);
            let after = chars.peek().copied();
            // Threads are in the order of their start, so the leftmost one reaches a state first.
            self.unpaid_steps = self.unpaid_steps.saturating_add(threads.len());
            std::mem::swap(&mut threads, &mut previous);
            for (pc, start) in previous.drain(..) {
                if best.is_some_and(|(best_start, _)| start > best_start) {
                    break;
                }
                if self.consumes(pc, ch)
                    && self.follow(&mut threads, (pc.saturating_add(1), start), Some(ch), after)
                {
                    best = Some((start, at));
                }
            }
            before = Some(ch);
        }
    }

    fn consumes(&self, pc: usize, ch: char) -> bool {
        match self.program.get(pc) {
            Some(Inst::Any) => true,
            Some(Inst::Char(want)) if self.ignore_case => want.eq_ignore_ascii_case(&ch),
            Some(Inst::Char(want)) => *want == ch,
            Some(Inst::Set(set)) => set.contains(ch, self.ignore_case),
            _ => false,
        }
    }

    /// Adds to `threads` every state that consumes a character and can be reached from `thread`
    /// without one. Returns whether the end of the pattern can be reached.
    fn follow(
        &mut self,
        threads: &mut Vec<Thread>,
        thread: Thread,
        before: Option<char>,
        after: Option<char>,
    ) -> bool {
        let (first, start) = thread;
        let mut matched = false;
        self.pending.push(first);
        while let Some(pc) = self.pending.pop() {
            self.unpaid_steps = self.unpaid_steps.saturating_add(1);
            let Some(reached) = self.reached.get_mut(pc).filter(|step| **step != self.step) else {
                continue;
            };
            *reached = self.step;
            match self.program.get(pc) {
                Some(Inst::Jump(to)) => self.pending.push(*to),
                Some(Inst::Split(a, b)) => self.pending.extend([*b, *a]),
                Some(Inst::Assert(assertion)) => {
                    if holds(*assertion, before, after) {
                        self.pending.push(pc.saturating_add(1));
                    }
                }
                Some(Inst::Match) => matched = true,
                Some(_) => threads.push((pc, start)),
                None => {}
            }
        }
        matched
    }
}

fn holds(assertion: Assertion, before: Option<char>, after: Option<char>) -> bool {
    let is_word = |ch: Option<char>| ch.is_some_and(|c| c.is_alphanumeric() || c == '_');
    match assertion {
        Assertion::LineStart => before.is_none(),
        Assertion::LineEnd => after.is_none(),
        Assertion::WordBoundary(wanted) => (is_word(before) != is_word(after)) == wanted,
        Assertion::NoWordBefore => !is_word(before),
        Assertion::NoWordAfter => !is_word(after),
    }
}

/// The text a pattern stands for if it has no special characters.
fn literal(node: &Node, ignore_case: bool) -> Option<String> {
    let Node::Concat(items) = node else {
        return None;
    };
    items
        .iter()
        .map(|item| match item {
            Node::Char(ch) if ignore_case => Some(ch.to_ascii_lowercase()),
            Node::Char(ch) => Some(*ch),
            _ => None,
        })
        .collect()
}
