//! Names, functions, `CASE` and casts.

use super::{Expr, Fault, Parser, Sort};

impl Parser<'_> {
    pub(super) fn take(&mut self, expr: Expr) -> Expr {
        self.at += 1;
        expr
    }

    /// A column or a function, with the names of schema and table in front, which say nothing new here.
    pub(super) fn named(&mut self) -> Result<Expr, Fault> {
        let at = self.peek().map_or(0, |word| word.at);
        // `left('abc', 2)`: with a bracket behind them these two begin no join.
        let is_function = self.peek().is_some_and(|word| word.is("LEFT") || word.is("RIGHT")) && self.words.get(self.at + 1).is_some_and(|word| word.is("("));
        let mut name = if is_function { self.peek().map(|word| word.text.clone()).unwrap_or_default() } else { self.name()? };
        self.at += usize::from(is_function);
        while self.eat(".") {
            if self.eat("*") { return Ok(Expr::Star); }
            name = self.name()?;
        }
        if self.eat("(") {
            if name.eq_ignore_ascii_case("cast") {
                let inner = self.expr()?;
                self.expect("AS")?;
                let (_, kind) = self.table_name()?;
                while self.peek().is_some_and(|word| !word.is(")")) { self.at += 1; }
                self.expect(")")?;
                return Ok(Expr::Cast(inner.into(), kind));
            }
            if self.peek().is_some_and(|word| word.is("SELECT") || word.is("DISTINCT")) { return Err(Fault::TooHard); }
            let args = self.list()?;
            if self.peek().is_some_and(|word| word.is("OVER") || word.is("FILTER")) { return Err(Fault::TooHard); }
            return Ok(Expr::Call(name.to_ascii_lowercase(), args, at));
        }
        // `timestamp '2026-01-01'` and the like.
        if !self.maria && self.peek().is_some_and(|word| word.kind == Sort::Text) { return Err(Fault::TooHard); }
        let bare = ["current_user", "session_user", "current_database", "current_timestamp", "current_date", "user", "current_catalog", "current_schema", "localtimestamp"];
        if (!self.maria && name != "current_database" || name.eq_ignore_ascii_case("current_user") || name.eq_ignore_ascii_case("current_timestamp"))
            && bare.iter().any(|known| name.eq_ignore_ascii_case(known))
        {
            return Ok(Expr::Call(name.to_ascii_lowercase(), Vec::new(), at));
        }
        Ok(Expr::Column(name, at))
    }

    pub(super) fn case(&mut self) -> Result<Expr, Fault> {
        self.expect("CASE")?;
        let subject = if self.peek().is_some_and(|word| word.is("WHEN")) { None } else { Some(Box::new(self.expr()?)) };
        let mut branches = Vec::new();
        while self.eat("WHEN") {
            let when = self.expr()?;
            self.expect("THEN")?;
            branches.push((when, self.expr()?));
        }
        if branches.is_empty() { return Err(self.syntax()); }
        let other = if self.eat("ELSE") { Some(Box::new(self.expr()?)) } else { None };
        self.expect("END")?;
        Ok(Expr::Case(subject, branches, other))
    }

    /// `x::text`, as often as it stands there.
    pub(super) fn cast(&mut self, mut expr: Expr) -> Result<Expr, Fault> {
        while !self.maria && self.eat("::") {
            let (_, name) = self.table_name()?;
            if self.eat("(") { self.list()?; }
            if self.peek().is_some_and(|word| word.is("[")) { return Err(Fault::TooHard); }
            self.one_more_sign()?;
            expr = Expr::Cast(expr.into(), name);
        }
        Ok(expr)
    }
}
