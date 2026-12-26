use super::charset::CharSet;

/// Nested groups and stacked repetitions a pattern may have; bounds the recursion of the parser.
const MAX_NESTING: usize = 32;
/// Largest repetition count in `{n,m}`, as in GNU regex.
const MAX_REPEAT: usize = 0x7fff;

const TOO_BIG: &str = "Regular expression too big";
const NO_PERL: &str = "Perl matching not supported in a --disable-perl-regexp build";

/// Pattern language selected by the options of `grep`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Syntax {
    Basic,
    Extended,
    Fixed,
    Perl,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Assertion {
    LineStart,
    LineEnd,
    /// `\b`, or `\B` if false.
    WordBoundary(bool),
    NoWordBefore,
    NoWordAfter,
}

pub(super) enum Node {
    Char(char),
    Any,
    Set(CharSet),
    Assert(Assertion),
    Concat(Vec<Node>),
    Alternate(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: usize,
        max: Option<usize>,
    },
}

pub(super) fn parse_regex(pattern: &str, syntax: Syntax) -> Result<Node, &'static str> {
    if syntax == Syntax::Fixed {
        return Ok(Node::Concat(pattern.chars().map(Node::Char).collect()));
    }
    let chars: Vec<char> = pattern.chars().collect();
    Parser {
        chars: &chars,
        pos: 0,
        syntax,
        depth: 0,
    }
    .alternation()
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    syntax: Syntax,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos.saturating_add(offset)).copied()
    }

    fn advance(&mut self, count: usize) {
        self.pos = self.pos.saturating_add(count);
    }

    /// The operator at the current position and its length. In basic syntax all but `*` need a
    /// backslash, which makes them ordinary characters in extended syntax.
    fn operator(&self) -> Option<(char, usize)> {
        let ch = self.peek(0)?;
        if self.syntax != Syntax::Basic {
            return "()|*+?{".contains(ch).then_some((ch, 1));
        }
        if ch == '*' {
            return Some((ch, 1));
        }
        let next = self
            .peek(1)
            .filter(|next| ch == '\\' && "()|+?{".contains(*next))?;
        Some((next, 2))
    }

    fn eat(&mut self, wanted: char) -> bool {
        match self.operator() {
            Some((op, len)) if op == wanted => {
                self.advance(len);
                true
            }
            _ => false,
        }
    }

    fn alternation(&mut self) -> Result<Node, &'static str> {
        let mut branches = vec![self.branch()?];
        while self.eat('|') {
            branches.push(self.branch()?);
        }
        if self.operator().is_some_and(|(op, _)| op == ')') && self.depth == 0 {
            return Err("Unmatched ) or \\)");
        }
        match branches.pop() {
            Some(only) if branches.is_empty() => Ok(only),
            last => {
                branches.extend(last);
                Ok(Node::Alternate(branches))
            }
        }
    }

    fn branch(&mut self) -> Result<Node, &'static str> {
        let mut items: Vec<Node> = Vec::new();
        let mut at_start = true;
        while self.pos < self.chars.len() {
            let closes =
                |op| op == '|' || (op == ')' && (self.depth > 0 || self.syntax == Syntax::Basic));
            if self.operator().is_some_and(|(op, _)| closes(op)) {
                break;
            }
            let Some(mut node) = self.atom(at_start)? else {
                continue;
            };
            let is_anchor = matches!(node, Node::Assert(Assertion::LineStart));
            let mut stacked = 0usize;
            while !(is_anchor && at_start && self.syntax == Syntax::Basic)
                && let Some((min, max)) = self.repetition()?
            {
                stacked = stacked.saturating_add(1);
                if stacked > MAX_NESTING {
                    return Err(TOO_BIG);
                }
                node = Node::Repeat {
                    node: Box::new(node),
                    min,
                    max,
                };
            }
            at_start = is_anchor && at_start;
            items.push(node);
        }
        Ok(Node::Concat(items))
    }

    /// Reads one repetition operator, if there is one.
    fn repetition(&mut self) -> Result<Option<(usize, Option<usize>)>, &'static str> {
        let Some((op, len)) = self.operator() else {
            return Ok(None);
        };
        let bounds = match op {
            '*' => (0, None),
            '+' => (1, None),
            '?' => (0, Some(1)),
            '{' => {
                let Some((bounds, used)) = self.interval(len) else {
                    // An incomplete `{` is an ordinary character, except in basic syntax.
                    let basic = self.syntax == Syntax::Basic;
                    return if basic {
                        Err("Unmatched \\{")
                    } else {
                        Ok(None)
                    };
                };
                if bounds.1.is_some_and(|max| bounds.0 > max) {
                    return Err("Invalid content of \\{\\}");
                }
                if bounds.0.max(bounds.1.unwrap_or(0)) > MAX_REPEAT {
                    return Err(TOO_BIG);
                }
                self.advance(used);
                return Ok(Some(bounds));
            }
            _ => return Ok(None),
        };
        self.advance(len);
        Ok(Some(bounds))
    }

    /// Parses `{n}`, `{n,}`, `{,m}` or `{n,m}` whose opening brace has `open_len` characters.
    /// Returns the bounds and the length of the whole interval.
    fn interval(&self, open_len: usize) -> Option<((usize, Option<usize>), usize)> {
        let rest = self.chars.get(self.pos.saturating_add(open_len)..)?;
        let body: String = rest
            .iter()
            .take_while(|c| c.is_ascii_digit() || **c == ',')
            .collect();
        let close: &[char] = if self.syntax == Syntax::Basic {
            &['\\', '}']
        } else {
            &['}']
        };
        if body.is_empty() || !rest.get(body.len()..)?.starts_with(close) {
            return None;
        }
        let number = |text: &str| text.parse().unwrap_or(usize::MAX);
        let (min, max) = match body.split_once(',') {
            None => (number(&body), Some(number(&body))),
            Some((min, max)) => (
                if min.is_empty() { 0 } else { number(min) },
                (!max.is_empty()).then(|| number(max)),
            ),
        };
        let used = open_len
            .saturating_add(body.len())
            .saturating_add(close.len());
        Some(((min, max), used))
    }

    /// Parses one element. Returns `None` for a repetition with nothing to repeat, which has no
    /// effect in extended syntax.
    fn atom(&mut self, at_start: bool) -> Result<Option<Node>, &'static str> {
        if let Some((op, len)) = self.operator() {
            match op {
                '(' => {
                    self.advance(len);
                    if self.syntax == Syntax::Perl && self.peek(0) == Some('?') {
                        return Err(NO_PERL);
                    }
                    self.depth = self.depth.saturating_add(1);
                    if self.depth > MAX_NESTING {
                        return Err(TOO_BIG);
                    }
                    let group = self.alternation()?;
                    if !self.eat(')') {
                        return Err("Unmatched ( or \\(");
                    }
                    self.depth = self.depth.saturating_sub(1);
                    return Ok(Some(group));
                }
                '*' | '+' | '?' if at_start && self.syntax != Syntax::Basic => {
                    self.advance(len);
                    return Ok(None);
                }
                _ => {
                    self.advance(len);
                    return Ok(Some(Node::Char(op)));
                }
            }
        }
        let ch = self.peek(0).unwrap_or('\\');
        self.advance(1);
        let is_basic = self.syntax == Syntax::Basic;
        Ok(Some(match ch {
            '.' => Node::Any,
            '[' => {
                let rest = self.chars.get(self.pos..).unwrap_or(&[]);
                let (set, used) = CharSet::parse(rest, &['^'], self.syntax == Syntax::Perl)
                    .ok_or("Unmatched [, [^, [:, [., or [=")?;
                if set.has_reversed_range {
                    return Err("Invalid range end");
                }
                self.advance(used);
                Node::Set(set)
            }
            '^' if !is_basic || at_start => Node::Assert(Assertion::LineStart),
            '$' if !is_basic || self.peek(0).is_none() => Node::Assert(Assertion::LineEnd),
            '$' if self
                .operator()
                .is_some_and(|(op, _)| matches!(op, ')' | '|')) =>
            {
                Node::Assert(Assertion::LineEnd)
            }
            '\\' => return self.escape().map(Some),
            other => Node::Char(other),
        }))
    }

    /// Parses what follows a backslash that does not belong to an operator.
    fn escape(&mut self) -> Result<Node, &'static str> {
        let ch = self.peek(0).ok_or("Trailing backslash")?;
        self.advance(1);
        let is_perl = self.syntax == Syntax::Perl;
        Ok(match ch {
            'w' | 'W' => Node::Set(CharSet::word(ch == 'W')),
            's' | 'S' => Node::Set(CharSet::space(ch == 'S')),
            'd' | 'D' if is_perl => Node::Set(CharSet::digit(ch == 'D')),
            't' if is_perl => Node::Char('\t'),
            'K' | '1'..='9' if is_perl => return Err(NO_PERL),
            '1'..='9' => return Err("Invalid back reference"),
            'b' | 'B' => Node::Assert(Assertion::WordBoundary(ch == 'b')),
            '<' | '>' => Node::Concat(vec![
                Node::Assert(if ch == '<' {
                    Assertion::NoWordBefore
                } else {
                    Assertion::NoWordAfter
                }),
                Node::Assert(Assertion::WordBoundary(true)),
            ]),
            other => Node::Char(other),
        })
    }
}
