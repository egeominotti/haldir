//! The value of an expression.

use std::cmp::Ordering;

use haldir_core::KeySet;

use super::compare::Side;
use super::numbers::computed;
use super::patterns::{like, simple_pattern};
use super::{On, Run, Value, is_aggregate, number};
use crate::sql_budget::LOOKED_UP;
use crate::sql_functions::MAX_TEXT;
use crate::sql_parse::{Clause, Expr, Fault};
use crate::sql_table::Kind;

impl Run<'_> {
    /// MariaDB does not care how the name of a column is written.
    pub(super) fn place(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|column| if self.world.maria() { column.name.eq_ignore_ascii_case(name) } else { column.name == name })
    }

    pub(super) fn source(&self, expr: &Expr) -> Option<usize> {
        if let Expr::Column(name, _) = expr { self.place(name) } else { None }
    }

    /// Finds what is not there before the first row is read.
    pub(super) fn check(&self, expr: &Expr, clause: Clause) -> Result<(), Fault> {
        let all = |list: &[Expr]| list.iter().try_for_each(|expr| self.check(expr, clause));
        match expr {
            Expr::Column(name, at) => match self.place(name).and_then(|place| self.columns.get(place)) {
                Some(column) if column.known => Ok(()),
                Some(_) => Err(Fault::TooHard),
                None => Err(Fault::NoColumn(name.clone(), *at, clause)),
            },
            Expr::Variable(name) => self.variable(name).map(|_| ()),
            Expr::Call(name, args, _) if is_aggregate(name) && args.first() == Some(&Expr::Star) => Ok(()),
            Expr::Call(_, args, _) => all(args),
            Expr::Between(inner, ends) => self.check(inner, clause).and_then(|()| self.check(&ends.0, clause)).and_then(|()| self.check(&ends.1, clause)),
            Expr::Binary(_, a, b) | Expr::Like(a, b, _) => self.check(a, clause).and_then(|()| self.check(b, clause)),
            Expr::Not(inner) | Expr::IsNull(inner) | Expr::Cast(inner, _) => self.check(inner, clause),
            Expr::In(inner, list) => self.check(inner, clause).and_then(|()| all(list)),
            Expr::Case(subject, branches, other) => {
                subject.iter().chain(other).try_for_each(|expr| self.check(expr, clause))?;
                branches.iter().try_for_each(|(a, b)| self.check(a, clause).and_then(|()| self.check(b, clause)))
            }
            _ => Ok(()),
        }
    }

    /// Counts what a question makes this program do, which has better things to do than long texts.
    pub(super) fn worked(&self, more: usize) -> Result<(), Fault> {
        self.world.budget().work(more)
    }

    fn variable(&self, name: &str) -> Result<Value, Fault> {
        self.worked(LOOKED_UP)?;
        self.world.variable(name).ok_or_else(|| Fault::NoVariable(name.to_owned()))
    }

    pub(super) fn value(&self, expr: &Expr, on: On<'_>) -> Result<Value, Fault> {
        let value = self.found(expr, on)?;
        let size = value.text.as_ref().map_or(0, String::len);
        if size > MAX_TEXT { return Err(Fault::TooHard); }
        self.worked(16 + size).map(|()| value)
    }

    fn found(&self, expr: &Expr, on: On<'_>) -> Result<Value, Fault> {
        let maria = self.world.maria();
        let truth = |on: Option<bool>| Ok(Value::flag(on, maria));
        match expr {
            Expr::Star => Err(Fault::TooHard),
            Expr::Column(name, at) => {
                let place = self.place(name).ok_or_else(|| Fault::NoColumn(name.clone(), *at, Clause::Select))?;
                let row = match on {
                    On::Row(row) => Some(row),
                    // PostgreSQL wants a GROUP BY here.
                    On::All(_) if !maria => return Err(Fault::TooHard),
                    On::All(rows) => rows.first().map(Vec::as_slice),
                };
                let text = row.and_then(|row| row.get(place).cloned()).flatten();
                let keys = text.as_deref().filter(|_| self.may_hold_keys).map_or(KeySet::NONE, |text| self.world.keys_in(text));
                Ok(Value { text, kind: self.columns.get(place).map_or(Kind::Text, |column| column.kind), keys })
            }
            Expr::Text(text) => Ok(Value::new(text, Kind::Text)),
            Expr::Number(text) if text.contains('.') => Ok(Value::new(text, Kind::Money)),
            Expr::Number(text) => match text.parse::<i64>() {
                Ok(number) => Ok(Value::new(number, if i32::try_from(number).is_ok() { Kind::Int } else { Kind::Long })),
                Err(_) => Ok(Value::new(text, Kind::Money)),
            },
            Expr::Null => Ok(Value::null(Kind::Null)),
            Expr::Flag(on) => truth(Some(*on)),
            Expr::Variable(name) => self.variable(name),
            Expr::Call(name, args, at) if is_aggregate(name) => self.aggregate(name, args, *at, on),
            Expr::Call(name, args, at) => {
                let args = args.iter().map(|arg| self.value(arg, on)).collect::<Result<Vec<_>, _>>()?;
                self.called(name, &args, *at)
            }
            Expr::Cast(inner, kind) => self.cast(self.value(inner, on)?, kind),
            Expr::Not(inner) => truth(self.value(inner, on)?.is_true().map(|on| !on)),
            Expr::IsNull(inner) => truth(Some(self.value(inner, on)?.text.is_none())),
            Expr::In(inner, list) => {
                let left = Side::of(self.value(inner, on)?);
                let mut found = left.value.text.as_ref().map(|_| false);
                for other in list {
                    if found.is_some() && self.equal(&left, &Side::of(self.value(other, on)?))? == Some(true) { found = Some(true); }
                }
                truth(found)
            }
            Expr::Like(value, pattern, any_case) => {
                let (value, pattern) = (self.value(value, on)?.text, self.value(pattern, on)?.text);
                self.worked(value.as_ref().map_or(0, String::len).saturating_mul(1 + pattern.as_ref().map_or(0, String::len)))?;
                truth(value.zip(pattern).map(|(value, pattern)| like(&pattern, &value, *any_case)))
            }
            Expr::Case(subject, branches, other) => {
                let subject = subject.as_ref().map(|subject| self.value(subject, on).map(Side::of)).transpose()?;
                for (when, then) in branches {
                    let when = self.value(when, on)?;
                    let fits = match &subject {
                        Some(subject) => self.equal(subject, &Side::of(when))?,
                        None => when.is_true(),
                    };
                    if fits == Some(true) { return self.value(then, on); }
                }
                match (other, branches.first()) {
                    (Some(other), _) => self.value(other, on),
                    (None, Some((_, then))) => Ok(Value::null(self.value(then, on)?.kind)),
                    _ => Ok(Value::null(Kind::Null)),
                }
            }
            Expr::Between(inner, ends) => {
                let inner = Side::of(self.value(inner, on)?);
                let above = self.compared(&inner, &Side::of(self.value(&ends.0, on)?))?.map(Ordering::is_ge);
                let below = self.compared(&inner, &Side::of(self.value(&ends.1, on)?))?.map(Ordering::is_le);
                truth(both(above, below))
            }
            Expr::Binary(sign, a, b) => self.binary(sign, self.value(a, on)?, self.value(b, on)?),
        }
    }

    fn binary(&self, sign: &str, a: Value, b: Value) -> Result<Value, Fault> {
        let maria = self.world.maria();
        let truth = |on: Option<bool>| Ok(Value::flag(on, maria));
        let keys = a.keys.and(b.keys);
        match sign {
            "AND" => truth(both(a.is_true(), b.is_true())),
            "OR" => truth(match (a.is_true(), b.is_true()) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }),
            "||" => Ok(Value { keys, ..a.text.zip(b.text).map_or(Value::null(Kind::Text), |(a, b)| Value::new(a + &b, Kind::Text)) }),
            "+" | "-" | "*" | "/" | "%" | "DIV" => computed(sign, &a, &b, maria).map(|value| Value { keys, ..value }),
            "~" | "!~" => {
                let Some((text, pattern)) = a.text.zip(b.text) else { return truth(None) };
                self.worked(text.len() + pattern.len())?;
                let found = simple_pattern(&pattern, &text).ok_or(Fault::TooHard)?;
                truth(Some(found == (sign == "~")))
            }
            _ => truth(self.compared(&Side::of(a), &Side::of(b))?.map(|order| match sign {
                "=" => order.is_eq(),
                "<>" => order.is_ne(),
                "<" => order.is_lt(),
                ">" => order.is_gt(),
                "<=" => order.is_le(),
                _ => order.is_ge(),
            })),
        }
    }

    /// The value of a function, and which keys went into it.
    fn called(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault> {
        self.worked(match name {
            "has_table_privilege" | "to_regclass" | "current_setting" | "set_config" => LOOKED_UP,
            "pg_get_userbyid" | "password" => 1_000,
            _ => 100,
        })?;
        let mut keys = args.iter().fold(KeySet::NONE, |keys, arg| keys.and(arg.keys));
        // Nobody reads a key out of its length or its hash.
        if matches!(name, "length" | "char_length" | "character_length" | "octet_length" | "array_length" | "md5" | "sha1" | "sha" | "password") { keys = KeySet::NONE; }
        let value = self.world.function(name, args, at).inspect_err(|fault| {
            // Errors repeat what they are about.
            if !matches!(fault, Fault::TooHard | Fault::NoFunction(..)) { self.world.budget().show(keys); }
        })?;
        // These choose one of their values, and that says itself what is in it.
        if matches!(name, "coalesce" | "ifnull" | "nullif" | "if") { keys = value.keys; }
        Ok(Value { keys, ..value })
    }

    fn aggregate(&self, name: &str, args: &[Expr], at: usize, on: On<'_>) -> Result<Value, Fault> {
        let On::All(rows) = on else { return Err(Fault::TooHard) };
        let [arg] = args else { return Err(Fault::NoFunction(name.to_owned(), at, Vec::new())) };
        if *arg == Expr::Star { return if name == "count" { Ok(Value::new(rows.len(), Kind::Long)) } else { Err(Fault::TooHard) }; }
        let mut values = rows.iter().map(|row| self.value(arg, On::Row(row))).collect::<Result<Vec<_>, _>>()?;
        let kind = values.first().map_or(Kind::Text, |value| value.kind);
        values.retain(|value| value.text.is_some());
        match name {
            "count" => Ok(Value::new(values.len(), Kind::Long)),
            "max" | "min" => {
                let mut best: Option<Side> = None;
                for value in values {
                    let value = Side::of(value);
                    let better = match &best {
                        Some(best) => self.compared(&value, best)? == Some(if name == "max" { Ordering::Greater } else { Ordering::Less }),
                        None => true,
                    };
                    if better { best = Some(value); }
                }
                Ok(best.map_or(Value::null(kind), |best| best.value))
            }
            _ if matches!(kind, Kind::Int | Kind::Long | Kind::Serial) => {
                let sum = values.iter().filter_map(|value| value.text.as_deref()?.parse::<i64>().ok()).try_fold(0_i64, i64::checked_add);
                Ok(Value::new(sum.ok_or(Fault::TooHard)?, Kind::Long))
            }
            _ => Err(Fault::TooHard),
        }
    }

    fn cast(&self, value: Value, kind: &str) -> Result<Value, Fault> {
        let kind = match kind.to_ascii_lowercase().as_str() {
            "text" | "char" | "nchar" | "varchar" | "binary" | "bpchar" => Kind::Text,
            "int" | "int4" | "integer" if !self.world.maria() => Kind::Int,
            "bool" | "boolean" => return Ok(Value::flag(value.text.as_deref().map(|text| ["t", "true", "on", "yes", "1", "y"].contains(&text)), false)),
            "int" | "int4" | "integer" | "signed" | "unsigned" | "int8" | "bigint" => Kind::Long,
            "numeric" | "decimal" => Kind::Money,
            "name" => Kind::Name,
            "regclass" if value.kind == Kind::Text => {
                let there = self.called("to_regclass", std::slice::from_ref(&value), 0)?;
                if there.text.is_some() { return Ok(there); }
                self.world.budget().show(value.keys);
                return Err(Fault::Own("42P01 named", format!("relation \"{}\" does not exist", value.text.unwrap_or_default())));
            }
            _ => return Err(Fault::TooHard),
        };
        match (&value.text, kind) {
            (Some(text), Kind::Int | Kind::Long | Kind::Money) if text.trim().parse::<f64>().is_err() => if self.world.maria() {
                Ok(Value::new(number(text), kind))
            } else {
                self.world.budget().show(value.keys);
                Err(Fault::NoNumber(kind, text.clone()))
            },
            _ => Ok(Value { kind, ..value }),
        }
    }
}

fn both(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}
