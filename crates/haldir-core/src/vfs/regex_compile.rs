use super::budget::ScanBudget;
use super::charset::CharSet;
use super::regex_parse::{Assertion, Node};

/// Instructions one compiled pattern may have.
const MAX_PROGRAM: usize = 4096;

pub(super) enum Inst {
    Char(char),
    Any,
    Set(CharSet),
    Assert(Assertion),
    Jump(usize),
    Split(usize, usize),
    Match,
}

/// Turns a pattern into the program that `Matcher` runs.
pub(super) struct Compiler<'a> {
    program: Vec<Inst>,
    budget: &'a mut ScanBudget,
}

impl<'a> Compiler<'a> {
    pub(super) fn compile(node: &Node, budget: &'a mut ScanBudget) -> Result<Vec<Inst>, &'static str> {
        let mut compiler = Self { program: Vec::new(), budget };
        compiler.node(node)?;
        compiler.emit(Inst::Match)?;
        Ok(compiler.program)
    }

    fn emit(&mut self, inst: Inst) -> Result<usize, &'static str> {
        if self.program.len() >= MAX_PROGRAM {
            return Err("Regular expression too big");
        }
        self.program.push(inst);
        Ok(self.program.len().saturating_sub(1))
    }

    /// Lets the split at `at` go on behind it, or skip to the current end of the program.
    fn skip_to_end(&mut self, at: usize) {
        let end = self.program.len();
        if let Some(inst) = self.program.get_mut(at) {
            *inst = Inst::Split(at.saturating_add(1), end);
        }
    }

    /// Each node is paid for every time it is compiled: a repeated group can hold any number of
    /// empty ones, which add no instruction.
    fn node(&mut self, node: &Node) -> Result<(), &'static str> {
        if !self.budget.spend(1) {
            return Err("Regular expression too big");
        }
        match node {
            Node::Char(ch) => self.emit(Inst::Char(*ch)).map(|_| ()),
            Node::Any => self.emit(Inst::Any).map(|_| ()),
            Node::Set(set) => self.emit(Inst::Set(set.clone())).map(|_| ()),
            Node::Assert(assertion) => self.emit(Inst::Assert(*assertion)).map(|_| ()),
            Node::Concat(items) => items.iter().try_for_each(|item| self.node(item)),
            Node::Alternate(branches) => {
                let mut ends = Vec::with_capacity(branches.len());
                for branch in branches {
                    let split = self.emit(Inst::Match)?;
                    self.node(branch)?;
                    ends.push(self.emit(Inst::Match)?);
                    self.skip_to_end(split);
                }
                // The last split leads here if no branch is left: a state that never matches.
                let dead_end = self.emit(Inst::Set(CharSet::new(false, &[])))?;
                for end in ends {
                    if let Some(inst) = self.program.get_mut(end) {
                        *inst = Inst::Jump(dead_end.saturating_add(1));
                    }
                }
                Ok(())
            }
            Node::Repeat { node, min, max } => {
                for _ in 0..*min {
                    let before = self.program.len();
                    self.node(node)?;
                    if self.program.len() == before {
                        return Ok(());
                    }
                }
                let Some(max) = max else {
                    let split = self.emit(Inst::Match)?;
                    self.node(node)?;
                    self.emit(Inst::Jump(split))?;
                    self.skip_to_end(split);
                    return Ok(());
                };
                let mut splits = Vec::new();
                for _ in *min..*max {
                    splits.push(self.emit(Inst::Match)?);
                    self.node(node)?;
                }
                splits
                    .into_iter()
                    .for_each(|split| self.skip_to_end(split));
                Ok(())
            }
        }
    }
}
