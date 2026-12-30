//! Expressions, from `OR` down to a single value.

use super::{Expr, Fault, MAX_DEPTH, Parser, Sort};

impl Parser<'_> {
    pub(crate) fn expr(&mut self) -> Result<Expr, Fault> {
        self.depth += 1;
        if self.depth > MAX_DEPTH { return Err(Fault::TooHard); }
        let mut left = self.both()?;
        while self.eat("OR") || self.maria && self.eat("||") {
            self.one_more_sign()?;
            left = Expr::Binary("OR", left.into(), self.both()?.into());
        }
        self.depth -= 1;
        Ok(left)
    }

    fn both(&mut self) -> Result<Expr, Fault> {
        let mut left = self.not()?;
        while self.eat("AND") || self.eat("&&") {
            self.one_more_sign()?;
            left = Expr::Binary("AND", left.into(), self.not()?.into());
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr, Fault> {
        if !self.eat("NOT") { return self.compared(); }
        self.depth += 1;
        if self.depth > MAX_DEPTH { return Err(Fault::TooHard); }
        let inner = self.not()?;
        self.depth -= 1;
        Ok(Expr::Not(inner.into()))
    }

    fn compared(&mut self) -> Result<Expr, Fault> {
        const SIGNS: [(&str, &str); 9] = [("=", "="), ("<>", "<>"), ("!=", "<>"), ("<=", "<="), (">=", ">="), ("<", "<"), (">", ">"), ("~", "~"), ("!~", "!~")];
        let left = self.sum()?;
        if self.eat("OPERATOR") {
            // psql writes `OPERATOR(pg_catalog.~)`.
            self.expect("(")?;
            self.name()?;
            self.expect(".")?;
            self.expect("~")?;
            self.expect(")")?;
            let right = self.sum()?;
            if self.eat("COLLATE") { self.table_name()?; }
            return Ok(Expr::Binary("~", left.into(), right.into()));
        }
        if let Some((_, sign)) = SIGNS.iter().find(|(text, _)| self.eat(text)) { return Ok(Expr::Binary(sign, left.into(), self.sum()?.into())); }
        if self.eat("IS") {
            let not = self.eat("NOT");
            self.expect("NULL")?;
            return Ok(maybe_not(Expr::IsNull(left.into()), not));
        }
        let not = self.eat("NOT");
        if self.eat("LIKE") { return Ok(maybe_not(Expr::Like(left.into(), self.sum()?.into(), self.maria), not)); }
        if self.eat("ILIKE") { return Ok(maybe_not(Expr::Like(left.into(), self.sum()?.into(), true), not)); }
        if self.eat("BETWEEN") {
            let low = self.sum()?;
            self.expect("AND")?;
            return Ok(maybe_not(Expr::Between(left.into(), (low, self.sum()?).into()), not));
        }
        if self.eat("IN") {
            self.expect("(")?;
            if self.peek().is_some_and(|word| word.is("SELECT")) { return Err(Fault::TooHard); }
            return Ok(maybe_not(Expr::In(left.into(), self.list()?), not));
        }
        if not { Err(self.syntax()) } else { Ok(left) }
    }

    /// In PostgreSQL `||` binds less than `+`. In MariaDB it is another word for `OR`.
    fn sum(&mut self) -> Result<Expr, Fault> {
        let mut left = self.sum_of_numbers()?;
        while !self.maria && self.eat("||") {
            self.one_more_sign()?;
            left = Expr::Binary("||", left.into(), self.sum_of_numbers()?.into());
        }
        if self.peek().is_some_and(|word| ["[", "->", "^", "|", "&"].iter().any(|sign| word.is(sign))) { return Err(Fault::TooHard); }
        Ok(left)
    }

    fn sum_of_numbers(&mut self) -> Result<Expr, Fault> {
        let mut left = self.product()?;
        loop {
            let sign = if self.eat("+") { "+" } else if self.eat("-") { "-" } else { return Ok(left) };
            self.one_more_sign()?;
            left = Expr::Binary(sign, left.into(), self.product()?.into());
        }
    }

    fn product(&mut self) -> Result<Expr, Fault> {
        let mut left = self.atom()?;
        loop {
            let sign = if self.eat("*") { "*" } else if self.eat("/") { "/" } else if self.eat("%") || self.maria && self.eat("MOD") { "%" } else if self.maria && self.eat("DIV") { "DIV" } else { return Ok(left) };
            self.one_more_sign()?;
            left = Expr::Binary(sign, left.into(), self.atom()?.into());
        }
    }

    /// The rest of a list after its bracket.
    pub(super) fn list(&mut self) -> Result<Vec<Expr>, Fault> {
        let mut items = Vec::new();
        if self.eat(")") { return Ok(items); }
        loop {
            items.push(if self.eat("*") { Expr::Star } else { self.expr()? });
            if self.eat(")") { return Ok(items); }
            // `extract(epoch FROM now())`, `group_concat(a SEPARATOR ';')`
            if self.peek().is_some_and(|word| ["FROM", "FOR", "IN", "USING", "ORDER", "SEPARATOR", "PLACING"].iter().any(|more| word.is(more))) { return Err(Fault::TooHard); }
            self.expect(",")?;
        }
    }

    fn atom(&mut self) -> Result<Expr, Fault> {
        let word = self.peek().ok_or(Fault::Syntax(None))?;
        let expr = match word.kind {
            Sort::Text | Sort::Number | Sort::Variable => {
                self.at += 1;
                let text = word.text.clone();
                match word.kind {
                    Sort::Text => Expr::Text(text),
                    Sort::Number => Expr::Number(text),
                    _ => Expr::Variable(text.to_ascii_lowercase().rsplit('.').next().unwrap_or_default().to_owned()),
                }
            }
            Sort::Sign if word.text == "(" => {
                self.at += 1;
                if self.peek().is_some_and(|word| word.is("SELECT")) { return Err(Fault::TooHard); }
                let inner = self.expr()?;
                self.expect(")")?;
                inner
            }
            Sort::Sign if word.text == "-" || word.text == "+" => {
                self.at += 1;
                self.one_more_sign()?;
                match (self.atom()?, word.text == "-") {
                    (Expr::Number(number), true) => Expr::Number(if let Some(positive) = number.strip_prefix('-') { positive.to_owned() } else { format!("-{number}") }),
                    (inner, true) => Expr::Binary("-", Expr::Number("0".to_owned()).into(), inner.into()),
                    (inner, false) => inner,
                }
            }
            // A variable of the session. Nobody has set it.
            Sort::Sign if word.text == "@" && self.maria => {
                self.at += 1;
                self.name()?;
                Expr::Cast(Expr::Null.into(), "char".to_owned())
            }
            Sort::Sign if word.text == "$" || word.text == "?" => return Err(Fault::TooHard),
            _ if word.is("NULL") => self.take(Expr::Null),
            _ if word.is("TRUE") => self.take(Expr::Flag(true)),
            _ if word.is("FALSE") => self.take(Expr::Flag(false)),
            _ if word.is("CASE") => self.case()?,
            _ if word.is("EXISTS") || word.is("ARRAY") => return Err(Fault::TooHard),
            _ => self.named()?,
        };
        self.cast(expr)
    }
}

fn maybe_not(expr: Expr, not: bool) -> Expr {
    if not { Expr::Not(expr.into()) } else { expr }
}
