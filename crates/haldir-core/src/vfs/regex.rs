use super::budget::ScanBudget;
use super::charset::CharSet;
use super::regex_parse::{Assertion, Node, Syntax, parse_regex};

/// Instructions one compiled pattern may have.
const MAX_PROGRAM: usize = 4096;
/// Steps of the pattern matcher that cost as much as looking at one byte.
const STEPS_PER_UNIT: usize = 2;
/// Charge for each search for a plain text in a line, on top of the bytes looked at. Otherwise a
/// file of empty lines would be free, however many patterns there are.
const SEARCH_COST: usize = 4;

enum Inst {
    Char(char),
    Any,
    Set(CharSet),
    Assert(Assertion),
    Jump(usize),
    Split(usize, usize),
    Match,
}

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
    pub(super) fn new(
        patterns: &[String],
        syntax: Syntax,
        options: MatchOptions,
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
            compile(&Node::Concat(whole), &mut matcher.program)?;
            emit(&mut matcher.program, Inst::Match)?;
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
            let found = literals
                .iter()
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

fn emit(program: &mut Vec<Inst>, inst: Inst) -> Result<usize, &'static str> {
    if program.len() >= MAX_PROGRAM {
        return Err("Regular expression too big");
    }
    program.push(inst);
    Ok(program.len().saturating_sub(1))
}

/// Lets the split at `at` go on behind it, or skip to the current end of the program.
fn skip_to_end(program: &mut [Inst], at: usize) {
    let end = program.len();
    if let Some(inst) = program.get_mut(at) {
        *inst = Inst::Split(at.saturating_add(1), end);
    }
}

fn compile(node: &Node, program: &mut Vec<Inst>) -> Result<(), &'static str> {
    match node {
        Node::Char(ch) => emit(program, Inst::Char(*ch)).map(|_| ()),
        Node::Any => emit(program, Inst::Any).map(|_| ()),
        Node::Set(set) => emit(program, Inst::Set(set.clone())).map(|_| ()),
        Node::Assert(assertion) => emit(program, Inst::Assert(*assertion)).map(|_| ()),
        Node::Concat(items) => items.iter().try_for_each(|item| compile(item, program)),
        Node::Alternate(branches) => {
            let mut ends = Vec::with_capacity(branches.len());
            for branch in branches {
                let split = emit(program, Inst::Match)?;
                compile(branch, program)?;
                ends.push(emit(program, Inst::Match)?);
                skip_to_end(program, split);
            }
            // The last split leads here if no branch is left: a state that never matches.
            let dead_end = emit(program, Inst::Set(CharSet::new(false, &[])))?;
            for end in ends {
                if let Some(inst) = program.get_mut(end) {
                    *inst = Inst::Jump(dead_end.saturating_add(1));
                }
            }
            Ok(())
        }
        Node::Repeat { node, min, max } => {
            for _ in 0..*min {
                let before = program.len();
                compile(node, program)?;
                if program.len() == before {
                    return Ok(());
                }
            }
            let Some(max) = max else {
                let split = emit(program, Inst::Match)?;
                compile(node, program)?;
                emit(program, Inst::Jump(split))?;
                skip_to_end(program, split);
                return Ok(());
            };
            let mut splits = Vec::new();
            for _ in *min..*max {
                splits.push(emit(program, Inst::Match)?);
                compile(node, program)?;
            }
            splits
                .into_iter()
                .for_each(|split| skip_to_end(program, split));
            Ok(())
        }
    }
}
