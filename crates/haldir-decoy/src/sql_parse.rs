//! Reads a `SELECT` of one table. Everything else that a real database could do is "too hard".

use crate::sql_table::Kind;
use crate::sql_words::{Sort, Word};

mod expr;
mod names;

/// So deep expressions may stand in one another.
const MAX_DEPTH: u8 = 24;
/// Each sign in a chain such as `1 + 1 + 1` is one more level for who computes it.
const MAX_SIGNS: u8 = 100;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    Star,
    /// With the place in the question, for the error if there is none.
    Column(String, usize),
    Text(String),
    Number(String),
    Null,
    Flag(bool),
    Variable(String),
    Call(String, Vec<Expr>, usize),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Between(Box<Expr>, Box<(Expr, Expr)>),
    Not(Box<Expr>),
    IsNull(Box<Expr>),
    In(Box<Expr>, Vec<Expr>),
    /// The flag says that case does not matter.
    Like(Box<Expr>, Box<Expr>, bool),
    Case(Option<Box<Expr>>, Vec<(Expr, Expr)>, Option<Box<Expr>>),
    Cast(Box<Expr>, String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Item {
    pub(crate) expr: Expr,
    pub(crate) alias: Option<String>,
    /// As it stands in the question.
    pub(crate) text: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Select {
    pub(crate) items: Vec<Item>,
    pub(crate) schema: Option<String>,
    pub(crate) table: Option<String>,
    pub(crate) table_at: usize,
    pub(crate) alias: Option<String>,
    pub(crate) distinct: bool,
    /// Further tables of a join. Only the lists that a database keeps of itself know them.
    pub(crate) joined: Vec<String>,
    pub(crate) filter: Option<Expr>,
    pub(crate) order: Vec<(Expr, bool)>,
    pub(crate) limit: Option<usize>,
    pub(crate) offset: usize,
}

impl Select {
    /// `SELECT *`, still without a table.
    pub(crate) fn all() -> Self {
        Self { items: vec![Item { expr: Expr::Star, alias: None, text: "*".to_owned() }], ..Self::default() }
    }
}

/// The part of a question in which something is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clause {
    Select,
    Where,
    Order,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// At this place, or at the end.
    Syntax(Option<usize>),
    /// Only the real program could answer this.
    TooHard,
    /// `SELECT *` without a table.
    NoTables,
    NoTable(Option<String>, String, usize),
    NoColumn(String, usize, Clause),
    NoFunction(String, usize, Vec<Kind>),
    NoVariable(String),
    /// This text is not of that type.
    NoNumber(Kind, String),
    /// `INTO OUTFILE` and the like.
    IntoFile,
    /// An error that only one of the databases has, with its code.
    Own(&'static str, String),
}

pub(crate) struct Parser<'a> {
    question: &'a str,
    words: &'a [Word],
    at: usize,
    depth: u8,
    signs: u8,
    maria: bool,
}

/// These begin a part of a question, so they are no names.
const RESERVED: [&str; 34] = [
    "FROM", "WHERE", "ORDER", "LIMIT", "OFFSET", "GROUP", "HAVING", "UNION", "JOIN", "LEFT", "RIGHT", "INNER", "CROSS", "ON", "AND", "OR", "NOT", "AS",
    "SELECT", "INTO", "CASE", "WHEN", "THEN", "ELSE", "END", "LIKE", "IN", "IS", "BETWEEN", "PROCEDURE", "FETCH", "INTERSECT", "EXCEPT", "FOR",
];

/// What may stand after `SELECT`, in PostgreSQL only the first two. `mysqldump` writes `SQL_NO_CACHE`.
const HINTS: [&str; 9] = ["DISTINCT", "ALL", "SQL_NO_CACHE", "SQL_CACHE", "SQL_CALC_FOUND_ROWS", "SQL_BUFFER_RESULT", "SQL_SMALL_RESULT", "HIGH_PRIORITY", "STRAIGHT_JOIN"];

impl<'a> Parser<'a> {
    pub(crate) fn new(question: &'a str, words: &'a [Word], maria: bool) -> Self {
        Self { question, words, at: 0, depth: 0, signs: 0, maria }
    }

    fn peek(&self) -> Option<&'a Word> {
        self.words.get(self.at)
    }

    pub(crate) fn eat(&mut self, text: &str) -> bool {
        let found = self.peek().is_some_and(|word| word.is(text));
        self.at += usize::from(found);
        found
    }

    /// Goes on at this place of the question.
    pub(crate) fn skip_to(&mut self, at: usize) {
        self.at = self.words.iter().position(|word| word.at >= at).unwrap_or(self.words.len());
    }

    fn one_more_sign(&mut self) -> Result<(), Fault> {
        self.signs += 1;
        if self.signs > MAX_SIGNS { Err(Fault::TooHard) } else { Ok(()) }
    }

    pub(crate) fn syntax(&self) -> Fault {
        Fault::Syntax(self.peek().map(|word| word.at))
    }

    pub(crate) fn expect(&mut self, text: &str) -> Result<(), Fault> {
        if self.eat(text) { Ok(()) } else { Err(self.syntax()) }
    }

    /// A name, in lower case unless it stands in quotes.
    pub(crate) fn name(&mut self) -> Result<String, Fault> {
        let word = self.peek().ok_or(Fault::Syntax(None))?;
        let name = match word.kind {
            Sort::Name => word.text.clone(),
            Sort::Word if !RESERVED.iter().any(|reserved| word.is(reserved)) => if self.maria { word.text.clone() } else { word.text.to_lowercase() },
            _ => return Err(self.syntax()),
        };
        self.at += 1;
        Ok(name)
    }

    fn alias(&mut self) -> Result<Option<String>, Fault> {
        if self.eat("AS") {
            if let Some(word) = self.peek().filter(|word| word.kind == Sort::Text && self.maria) {
                self.at += 1;
                return Ok(Some(word.text.clone()));
            }
            // After `AS`, words like `end` are names too.
            if let Some(word) = self.peek().filter(|word| word.kind == Sort::Word) {
                self.at += 1;
                return Ok(Some(if self.maria { word.text.clone() } else { word.text.to_lowercase() }));
            }
            return self.name().map(Some);
        }
        let is_name = self.peek().is_some_and(|word| matches!(word.kind, Sort::Name) || word.kind == Sort::Word && !RESERVED.iter().any(|reserved| word.is(reserved)));
        if is_name { self.name().map(Some) } else { Ok(None) }
    }

    pub(crate) fn select(&mut self) -> Result<Select, Fault> {
        self.expect("SELECT")?;
        let mut select = Select::default();
        while let Some(word) = self.peek().filter(|word| HINTS.iter().take(if self.maria { HINTS.len() } else { 2 }).any(|hint| word.is(hint))) {
            select.distinct |= word.is("DISTINCT");
            self.at += 1;
        }
        if !self.maria && self.at_end() { return Ok(select); }
        loop {
            let from = self.peek().map_or(0, |word| word.at);
            let expr = if self.eat("*") { Expr::Star } else { self.expr()? };
            let to = self.words.get(self.at.saturating_sub(1)).map_or(0, |word| word.end);
            let alias = self.alias()?;
            select.items.push(Item { expr, alias, text: self.question.get(from..to).unwrap_or_default().to_owned() });
            if !self.eat(",") { break; }
        }
        if self.eat("INTO") { return Err(Fault::IntoFile); }
        if self.eat("FROM") { self.from(&mut select)?; }
        if self.eat("WHERE") { select.filter = Some(self.expr()?); }
        if self.eat("ORDER") {
            self.expect("BY")?;
            loop {
                let expr = self.expr()?;
                let down = self.eat("DESC");
                if !down { self.eat("ASC"); }
                select.order.push((expr, down));
                if !self.eat(",") { break; }
            }
        }
        if self.eat("LIMIT") && !self.eat("ALL") {
            let first = self.count()?;
            if self.maria && self.eat(",") {
                select.offset = first.unwrap_or(0);
                select.limit = self.count()?;
            } else {
                select.limit = first;
            }
        }
        if self.eat("OFFSET") { select.offset = self.count()?.unwrap_or(0); }
        if self.eat("INTO") { return Err(Fault::IntoFile); }
        self.end()?;
        Ok(select)
    }

    fn at_end(&self) -> bool {
        self.peek().is_none_or(|word| word.is(";")) && self.words.get(self.at + 1).is_none()
    }

    /// The question ends here, or goes on with something that is too hard, or is wrong.
    pub(crate) fn end(&mut self) -> Result<(), Fault> {
        const MORE: [&str; 16] = [
            "GROUP", "HAVING", "UNION", "JOIN", "LEFT", "RIGHT", "INNER", "CROSS", "NATURAL", "FOR", "PROCEDURE", "FETCH", "INTERSECT", "EXCEPT", "WINDOW", "COLLATE",
        ];
        if self.at_end() { return Ok(()); }
        if self.peek().is_some_and(|word| MORE.iter().any(|more| word.is(more))) { return Err(Fault::TooHard); }
        Err(self.syntax())
    }

    /// The number after `LIMIT` or `OFFSET`. PostgreSQL takes `NULL` too, and a text: so a value of a driver comes.
    fn count(&mut self) -> Result<Option<usize>, Fault> {
        if !self.maria && self.eat("NULL") { return Ok(None); }
        let word = self.peek().filter(|word| word.kind == Sort::Number || !self.maria && word.kind == Sort::Text).ok_or_else(|| self.syntax())?;
        self.at += 1;
        if word.text.is_empty() || word.text.bytes().any(|byte| !byte.is_ascii_digit()) { return Err(Fault::TooHard); }
        Ok(Some(word.text.parse().unwrap_or(usize::MAX)))
    }

    fn from(&mut self, select: &mut Select) -> Result<(), Fault> {
        if self.peek().is_some_and(|word| word.is("(")) { return Err(Fault::TooHard); }
        select.table_at = self.peek().map_or(0, |word| word.at);
        let (schema, table) = self.table_name()?;
        (select.schema, select.table) = (schema, Some(table));
        select.alias = self.alias()?;
        loop {
            let comma = self.eat(",");
            let before = self.at;
            for word in ["LEFT", "RIGHT", "INNER", "CROSS", "OUTER"] { self.eat(word); }
            if !comma && !self.eat("JOIN") {
                self.at = before;
                return Ok(());
            }
            if self.peek().is_some_and(|word| word.is("(")) { return Err(Fault::TooHard); }
            let (_, table) = self.table_name()?;
            select.joined.push(table);
            self.alias()?;
            if self.eat("ON") { self.expr()?; }
        }
    }

    pub(crate) fn table_name(&mut self) -> Result<(Option<String>, String), Fault> {
        let first = self.name()?;
        if !self.eat(".") { return Ok((None, first)); }
        let second = self.name()?;
        // A database in front as well.
        if self.eat(".") { return Ok((Some(second), self.name()?)); }
        Ok((Some(first), second))
    }
}
