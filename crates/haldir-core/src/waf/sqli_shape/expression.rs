//! Follows the parts of an expression, and tells how much of it only stands in code.

use super::Weight;
use super::parts::Part;
use crate::waf::sqli_probes::is_asking_call;
use super::vocabulary::{CODE_JOINTS, CONSTANTS, ENDINGS, FUNCTIONS, JOINT_FUNCTIONS, JOINTS, LAST, LOGIC, OPENERS, STARTS, UNITS, has_wildcard, is_one_of};
use crate::waf::xss_shell_lexer::eq_ci;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Last<'a> {
    Start,
    Operand(&'a [u8]),
    /// `like`, `in`, `limit`: what follows is an operand, another of these, or nothing.
    Joint(&'a [u8]),
    Symbol(&'a [u8]),
    Logic,
    Open,
    Comma,
    Semicolon,
}

pub(super) struct Expression<'a> {
    last: Last<'a>,
    /// The operand in front of the last comparison, while the one behind it is awaited.
    compared: Option<&'a [u8]>,
    weight: Weight,
    is_sure: bool,
    depth: u32,
    has_logic: bool,
    is_union: bool,
    pub(super) starts_with_logic: bool,
    /// Words that SQL does not know: columns, or text.
    pub(super) has_names: bool,
    /// Behind `select` or `limit` commas and aliases may follow.
    has_clause: bool,
    /// `limit 1` or `order by`, which stands at the end of a statement.
    pub(super) has_limit: bool,
    /// A logical operator stands outside all parentheses.
    is_open_logic: bool,
    /// Nothing but values has come since the last `in (`.
    is_list: bool,
    /// The last parenthesis belongs to a function that SQL has.
    is_call: bool,
    /// `like` stands behind `not`.
    is_negated: bool,
    is_between: bool,
    /// `between 1 and 2` or `id<<1`, which hardly stands in front of a dash.
    pub(super) has_range: bool,
    /// 1 behind `case`, 2 behind its `when`.
    case: u8,
}

impl<'a> Expression<'a> {
    pub(super) const fn empty() -> Self {
        Self {
            last: Last::Start, compared: None, weight: Weight::Words, is_sure: false, depth: 0, has_logic: false, is_union: false, starts_with_logic: false,
            has_names: false, has_clause: false, has_limit: false, is_open_logic: false, is_list: false, is_call: false, is_negated: false, is_between: false, has_range: false, case: 0,
        }
    }

    pub(super) const fn behind_an_operand() -> Self { Self { last: Last::Operand(&[]), ..Self::empty() } }

    pub(super) const fn weight(&self) -> Weight { self.weight }

    /// Even without a comment behind it this is no text.
    pub(super) const fn is_sure(&self) -> bool { self.is_sure && self.is_open_logic }

    pub(super) fn is_complete(&self) -> bool {
        self.has_logic && match self.last {
            Last::Joint(word) => is_one_of(word, LAST),
            last => matches!(last, Last::Operand(_) | Last::Semicolon),
        }
    }

    /// A `;` ends it.
    pub(super) const fn is_statement(&self) -> bool { matches!(self.last, Last::Semicolon) }

    fn weigh(&mut self, weight: Weight) { self.weight = self.weight.max(weight); }

    fn be_sure(&mut self) { self.weight = Weight::Code; self.is_sure = true; }

    /// Takes the next part, or tells that this is no expression.
    pub(super) fn push(&mut self, part: Part<'a>) -> bool {
        match part {
            Part::Number(text) => {
                self.weigh(Weight::Values);
                self.has_limit |= matches!(self.last, Last::Joint(word) if is_one_of(word, &[b"limit", b"offset", b"having"]));
                if self.is_behind_code() { self.be_sure(); }
                self.operand(text)
            }
            Part::Text(text) => {
                let content = text.iter().skip_while(|b| !matches!(b, b'\'' | b'"'));
                if text.iter().any(u8::is_ascii_digit) && !content.clone().any(u8::is_ascii_alphabetic) { self.weigh(Weight::Values); }
                // MySQL puts strings side by side together.
                let is_joined = matches!(self.last, Last::Operand(before) if before.last() == text.last() && !text.ends_with(b"$"));
                let is_compared = match self.last {
                    Last::Symbol(_) => self.compared.is_some(),
                    // `similar to 'a'`
                    Last::Joint(word) if is_one_of(word, &[b"between", b"to"]) => true,
                    Last::Joint(word) => eq_ci(word, b"like") && (self.is_negated || has_wildcard(text)),
                    _ => false,
                };
                if is_compared || self.is_behind_code() || text.first() == Some(&b'$') { self.be_sure(); }
                is_joined || self.operand(text)
            }
            Part::Word(word) => self.word(word),
            Part::Symbol(text) => self.symbol(text),
            Part::Open { is_glued, is_round } => self.open(is_glued, is_round),
            Part::Close => self.close(),
            Part::Comma => {
                let is_fine = matches!(self.last, Last::Operand(_)) && (self.depth > 0 || self.has_clause);
                self.last = Last::Comma;
                is_fine
            }
            Part::Semicolon => {
                let is_fine = self.is_complete();
                self.last = Last::Semicolon;
                is_fine
            }
            Part::OpenText(..) | Part::End(_) | Part::Stray => false,
        }
    }

    /// `glob 'a'` and `div 2`, but not the `div elements` of a text.
    fn is_behind_code(&self) -> bool { matches!(self.last, Last::Joint(word) if is_one_of(word, CODE_JOINTS)) }

    fn operand(&mut self, text: &'a [u8]) -> bool {
        let is_fine = !matches!(self.last, Last::Operand(_)) || self.has_clause;
        if let Some(before) = self.compared.take() && before.eq_ignore_ascii_case(text) {
            // `5 is 5 and that is that`
            if matches!(self.last, Last::Joint(word) if eq_ci(word, b"is")) { self.weigh(Weight::Code); } else { self.be_sure(); }
        }
        self.last = Last::Operand(text);
        is_fine
    }

    fn word(&mut self, word: &'a [u8]) -> bool {
        if self.last == Last::Symbol(b"::") { return self.operand(word); }
        // `between 1 and 2`
        if self.is_between && eq_ci(word, b"and") {
            self.is_between = false;
            self.has_range |= matches!(self.last, Last::Operand([b'0'..=b'9' | b'\'' | b'"', ..]));
            self.last = Last::Joint(word);
            return true;
        }
        if is_one_of(word, LOGIC) {
            let is_fine = matches!(self.last, Last::Operand(_) | Last::Joint(_));
            self.starts_with_logic |= !self.has_logic && self.last == Last::Operand(&[]);
            (self.has_logic, self.is_open_logic) = (true, self.is_open_logic || self.depth == 0);
            if eq_ci(word, b"xor") { self.weigh(Weight::Code); }
            self.last = Last::Logic;
            return is_fine;
        }
        if eq_ci(word, b"null") {
            // `is null`, `is not null`
            if matches!(self.last, Last::Joint(before) if is_one_of(before, &[b"is", b"not"])) { self.be_sure(); }
            self.weigh(Weight::Code);
            return self.operand(word);
        }
        if matches!(self.last, Last::Operand(_) | Last::Joint(_)) && (is_one_of(word, ENDINGS) || is_one_of(word, UNITS)) {
            if is_one_of(word, ENDINGS) && (self.case == 2 || !eq_ci(word, b"end")) { self.be_sure(); }
            self.last = Last::Operand(word);
            return true;
        }
        let is_code = is_one_of(word, CODE_JOINTS);
        if is_code || is_one_of(word, JOINTS) {
            if eq_ci(word, b"case") { self.case = 1; }
            if eq_ci(word, b"when") && self.case == 1 { self.case = 2; }
            let is_behind = |first: &[u8]| matches!(self.last, Last::Joint(before) if eq_ci(before, first));
            let is_pair = (eq_ci(word, b"to") && is_behind(b"similar")) || (eq_ci(word, b"from") && is_behind(b"distinct"));
            // A union without `select`, which the tokens do not show.
            let is_union = is_one_of(word, &[b"table", b"values"]) && (is_behind(b"union") || (self.is_union && (is_behind(b"all") || is_behind(b"distinct"))));
            let goes_on = is_behind(b"union") && is_one_of(word, &[b"all", b"distinct"]);
            self.has_limit |= (eq_ci(word, b"by") && (is_behind(b"order") || is_behind(b"group"))) || (eq_ci(word, b"share") && is_behind(b"in"));
            (self.has_logic, self.is_union) = (self.has_logic || is_union, is_union || goes_on);
            if is_union || is_one_of(word, &[b"collate"]) || (is_pair && eq_ci(word, b"from")) { self.be_sure(); }
            if is_code || is_pair { self.weigh(Weight::Code); }
            if is_pair { self.compared = Some(b"("); }
            self.is_between |= eq_ci(word, b"between");
            let is_misplaced = match self.last {
                Last::Operand(_) => is_one_of(word, STARTS),
                Last::Logic => !is_one_of(word, OPENERS),
                Last::Joint(before) if eq_ci(word, b"select") => !is_one_of(before, &[b"union", b"all", b"distinct"]),
                Last::Semicolon => eq_ci(word, b"select"),
                Last::Joint(before) => is_one_of(before, &[b"similar", b"sounds"]) && !is_pair && !eq_ci(word, b"like"),
                _ => false,
            };
            if is_misplaced || (eq_ci(word, b"to") && !is_pair) { return false; }
            if is_one_of(word, &[b"select", b"limit", b"by", b"values"]) { self.has_clause = true; }
            self.is_negated = matches!(self.last, Last::Joint(before) if eq_ci(before, b"not"));
            if let Last::Operand(before) = self.last && is_one_of(word, &[b"is", b"like", b"ilike", b"glob", b"rlike", b"regexp", b"sounds"]) { self.compared = Some(before); }
            self.last = Last::Joint(word);
            return true;
        }
        // `die() for exception`
        if matches!(self.last, Last::Joint(before) if is_one_of(before, &[b"for", b"with", b"similar", b"sounds"])) { return false; }
        if word.first() == Some(&b'.') { return self.last == Last::Operand(b")"); }
        if is_one_of(word, CONSTANTS) || word.contains(&b'.') || word.first().is_some_and(|b| matches!(b, b'`' | b'"')) {
            self.weigh(Weight::Values);
        } else if word.starts_with(b"@@") {
            self.be_sure();
        } else if !is_asking_call(word) || self.last == Last::Logic {
            (self.has_names, self.is_list) = (true, false);
        }
        if word.contains(&b'.') { self.has_names = true; }
        self.operand(word)
    }

    fn symbol(&mut self, text: &'a [u8]) -> bool {
        let unary = text.iter().rev().take_while(|b| matches!(b, b'+' | b'-' | b'~' | b'!' | b'@')).count();
        let Last::Operand(before) = self.last else {
            // `count(*)`
            if text == b"*" && matches!(self.last, Last::Open | Last::Joint(_)) { self.last = Last::Operand(text); return true; }
            let is_prefix = unary == text.len() || matches!(text, b"|/" | b"||/");
            if is_prefix { self.weigh(Weight::Values); }
            return is_prefix && self.last != Last::Comma;
        };
        let operator = if matches!(text, b"^@" | b"<@" | b"~~" | b"!~" | b"!~~") { text } else { text.get(..(text.len() - unary).max(1)).unwrap_or(text) };
        self.last = Last::Symbol(operator);
        match operator {
            b"||" | b"&&" => {
                self.starts_with_logic |= !self.has_logic && before.is_empty();
                (self.has_logic, self.is_open_logic) = (true, self.is_open_logic || self.depth == 0);
                self.last = Last::Logic;
            }
            b"==" | b"<=>" | b"@>" | b"<@" | b"^@" | b"~~" | b"~~*" | b"!~~" | b"!~" | b"!~*" | b"!~~*" | b"~*" | b"->>" | b":=" => {
                self.be_sure();
                self.compared = Some(before);
            }
            b"?" => return self.weight == Weight::Code,
            b"=" | b"::" | b"!=" | b"<>" | b"<=" | b">=" | b"<" | b">" | b"~" | b"!" => {
                self.weigh(Weight::Code);
                self.compared = Some(before);
            }
            b"-" | b"/" => self.is_list = false, // `in (20-25)`
            b"+" | b"*" | b"%" | b"&" | b"|" | b"^" | b"#" | b"->" => {}
            b"<<" | b">>" => self.has_range = true,
            _ => return false,
        }
        true
    }

    fn open(&mut self, is_glued: bool, is_round: bool) -> bool {
        self.depth += 1;
        match self.last {
            Last::Operand(name) => {
                let is_function = is_one_of(name, FUNCTIONS) || is_asking_call(name);
                self.weigh(Weight::Values);
                self.is_call = is_function && is_glued;
                self.has_limit |= eq_ci(name, b"analyse");
                if !is_glued && !is_function { return false; }
            }
            Last::Joint(word) => {
                self.is_list = is_round && eq_ci(word, b"in");
                // `window w as ()`
                self.has_limit |= eq_ci(word, b"as");
                self.is_call = is_glued && is_one_of(word, JOINT_FUNCTIONS);
                if is_one_of(word, &[b"array", b"row"]) { self.weigh(Weight::Code); } else if eq_ci(word, b"overlaps") { self.be_sure(); }
                self.is_open_logic |= is_glued && self.is_union && eq_ci(word, b"values");
            }
            // `(1,2)=(1,2)`
            Last::Symbol(_) if self.compared == Some(b")") => self.be_sure(),
            _ => {}
        }
        self.last = Last::Open;
        true
    }

    fn close(&mut self) -> bool {
        // `x') or`: the first one belongs to the query of the application.
        if self.last == Last::Operand(&[]) { return true; }
        self.depth = self.depth.saturating_sub(1);
        let is_fine = matches!(self.last, Last::Operand(_) | Last::Joint(_) | Last::Open);
        // `item(s)`
        let is_ending = matches!(self.last, Last::Operand(text) if is_one_of(text, &[b"s", b"es", b"n", b"en", b"e", b"r", b"er", b"in"]));
        // `left(handed)`
        let is_word = matches!(self.last, Last::Operand(text) if text.iter().all(u8::is_ascii_alphabetic));
        if (self.is_list && matches!(self.last, Last::Operand(_))) || (self.is_call && !is_word) { self.be_sure(); }
        if self.is_call && !is_ending { self.weigh(Weight::Code); }
        (self.is_list, self.is_call) = (false, false);
        self.last = Last::Operand(b")");
        is_fine
    }

    /// The input ends in a string that the quote of the application closes.
    pub(super) fn takes_open_text(&self, content: &[u8], is_text: bool) -> bool {
        let is_code = self.weight == Weight::Code;
        let is_number = !content.is_empty() && content.iter().all(u8::is_ascii_digit);
        self.starts_with_logic && match self.last {
            Last::Symbol(operator) if self.compared.is_some() => !is_text || operator.iter().any(|b| matches!(b, b'=' | b'<' | b'>')),
            Last::Symbol(_) => is_code || (!is_text && (self.weight == Weight::Values || is_number)),
            // `the dogs' and cats like 'em`
            Last::Joint(word) if eq_ci(word, b"like") => is_code || self.is_negated || has_wildcard(content),
            Last::Joint(word) => is_one_of(word, CODE_JOINTS) || (self.compared.is_some() && !is_text),
            // `x'||confirm(1)||'` is a script.
            Last::Logic => is_code || (self.weight == Weight::Values && !is_text && !self.has_names) || is_number,
            _ => false,
        }
    }
}
