//! The value of an expression.

use std::cmp::Ordering;

use super::patterns::{like, simple_pattern};
use super::{On, Run, Value, is_aggregate, number};
use crate::sql_parse::{Clause, Expr, Fault};
use crate::sql_table::Kind;

/// No text grows beyond this.
const MAX_TEXT: usize = 16 * 1024;
/// In bytes, for one question.
const MAX_WORK: usize = 4 * 1024 * 1024;
/// So much is finding a table or a setting.
const LOOKED_UP: usize = 20_000;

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
            Expr::Variable(name) if self.world.variable(name).is_none() => Err(Fault::NoVariable(name.clone())),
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
    fn worked(&self, more: usize) -> Result<(), Fault> {
        self.work.set(self.work.get().saturating_add(more));
        if self.work.get() > MAX_WORK { Err(Fault::TooHard) } else { Ok(()) }
    }

    pub(super) fn value(&self, expr: &Expr, on: On<'_>) -> Result<Value, Fault> {
        let value = self.computed(expr, on)?;
        let size = value.text.as_ref().map_or(0, String::len);
        if size > MAX_TEXT { return Err(Fault::TooHard); }
        self.worked(16 + size).map(|()| value)
    }

    fn computed(&self, expr: &Expr, on: On<'_>) -> Result<Value, Fault> {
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
                Ok(Value { text: row.and_then(|row| row.get(place).cloned()).flatten(), kind: self.columns.get(place).map_or(Kind::Text, |column| column.kind) })
            }
            Expr::Text(text) => Ok(Value::new(text, Kind::Text)),
            Expr::Number(text) if text.contains('.') => Ok(Value::new(text, Kind::Money)),
            Expr::Number(text) => match text.parse::<i64>() {
                Ok(number) => Ok(Value::new(number, if i32::try_from(number).is_ok() { Kind::Int } else { Kind::Long })),
                Err(_) => Ok(Value::new(text, Kind::Money)),
            },
            Expr::Null => Ok(Value::null(Kind::Null)),
            Expr::Flag(on) => truth(Some(*on)),
            Expr::Variable(name) => {
                self.worked(LOOKED_UP)?;
                self.world.variable(name).ok_or_else(|| Fault::NoVariable(name.clone()))
            }
            Expr::Call(name, args, at) if is_aggregate(name) => self.aggregate(name, args, *at, on),
            Expr::Call(name, args, at) => {
                let args = args.iter().map(|arg| self.value(arg, on)).collect::<Result<Vec<_>, _>>()?;
                self.worked(if matches!(name.as_str(), "has_table_privilege" | "to_regclass" | "current_setting") { LOOKED_UP } else { 100 })?;
                self.world.function(name, &args, *at)
            }
            Expr::Cast(inner, kind) => self.cast(self.value(inner, on)?, kind),
            Expr::Not(inner) => truth(self.value(inner, on)?.is_true().map(|on| !on)),
            Expr::IsNull(inner) => truth(Some(self.value(inner, on)?.text.is_none())),
            Expr::In(inner, list) => {
                let value = self.value(inner, on)?;
                let mut found = value.text.as_ref().map(|_| false);
                for other in list {
                    if value.text.is_some() && self.equal(&value, &self.value(other, on)?)? == Some(true) { found = Some(true); }
                }
                truth(found)
            }
            Expr::Like(value, pattern, any_case) => {
                let (value, pattern) = (self.value(value, on)?.text, self.value(pattern, on)?.text);
                self.worked(value.as_ref().map_or(0, String::len) * pattern.as_ref().map_or(0, String::len))?;
                truth(value.zip(pattern).map(|(value, pattern)| like(&pattern, &value, *any_case)))
            }
            Expr::Case(subject, branches, other) => {
                let subject = subject.as_ref().map(|subject| self.value(subject, on)).transpose()?;
                for (when, then) in branches {
                    let when = self.value(when, on)?;
                    let fits = match &subject {
                        Some(subject) => self.equal(subject, &when)?,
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
                let inner = self.value(inner, on)?;
                let low = self.binary(">=", inner.clone(), self.value(&ends.0, on)?)?;
                self.binary("AND", low, self.binary("<=", inner, self.value(&ends.1, on)?)?)
            }
            Expr::Binary(sign, a, b) => self.binary(sign, self.value(a, on)?, self.value(b, on)?),
        }
    }

    fn binary(&self, sign: &str, a: Value, b: Value) -> Result<Value, Fault> {
        let maria = self.world.maria();
        let truth = |on: Option<bool>| Ok(Value::flag(on, maria));
        match sign {
            "AND" => truth(match (a.is_true(), b.is_true()) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            }),
            "OR" => truth(match (a.is_true(), b.is_true()) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }),
            "||" => Ok(a.text.zip(b.text).map_or(Value::null(Kind::Text), |(a, b)| Value::new(a + &b, Kind::Text))),
            "+" | "-" | "*" => {
                let kind = if a.kind == Kind::Int && b.kind == Kind::Int { Kind::Int } else { Kind::Long };
                let (Some(x), Some(y)) = (a.text, b.text) else { return Ok(Value::null(kind)) };
                let (Ok(x), Ok(y)) = (x.parse::<i64>(), y.parse::<i64>()) else { return Err(Fault::TooHard) };
                let result = match sign { "+" => x.checked_add(y), "-" => x.checked_sub(y), _ => x.checked_mul(y) };
                result.map(|result| Value::new(result, kind)).ok_or(Fault::TooHard)
            }
            "~" | "!~" => {
                let Some((text, pattern)) = a.text.zip(b.text) else { return truth(None) };
                let found = simple_pattern(&pattern, &text).ok_or(Fault::TooHard)?;
                truth(Some(found == (sign == "~")))
            }
            _ => {
                if a.text.is_none() || b.text.is_none() { return truth(None); }
                if sign == "=" || sign == "<>" { return truth(self.equal(&a, &b)?.map(|equal| equal == (sign == "="))); }
                let order = self.order(&a, &b);
                truth(Some(match sign { "<" => order.is_lt(), ">" => order.is_gt(), "<=" => order.is_le(), _ => order.is_ge() }))
            }
        }
    }

    fn equal(&self, a: &Value, b: &Value) -> Result<Option<bool>, Fault> {
        let (Some(x), Some(y)) = (&a.text, &b.text) else { return Ok(None) };
        // PostgreSQL reads a text as a value of the other type and refuses one that is none.
        if !self.world.maria() {
            for (value, other) in [(a, b), (b, a)] {
                let text = value.text.as_deref().unwrap_or_default();
                if value.kind == Kind::Text && other.kind.is_number() && text.trim().parse::<f64>().is_err() {
                    return Err(Fault::NoNumber(other.kind, text.to_owned()));
                }
                if value.kind == Kind::Text && other.kind == Kind::Flag {
                    let on = ["t", "true", "on", "yes", "1", "y"].contains(&text.to_ascii_lowercase().as_str());
                    return Ok(Some(on == (other.text.as_deref() == Some("t"))));
                }
            }
        }
        Ok(Some(if a.kind.is_number() || b.kind.is_number() { number(x).total_cmp(&number(y)).is_eq() }
            else if self.world.maria() { x.trim_end().to_lowercase() == y.trim_end().to_lowercase() } else { x == y }))
    }

    pub(super) fn order(&self, a: &Value, b: &Value) -> Ordering {
        match (&a.text, &b.text) {
            (Some(x), Some(y)) if a.kind.is_number() || b.kind.is_number() => number(x).total_cmp(&number(y)),
            (Some(x), Some(y)) if self.world.maria() => x.to_lowercase().cmp(&y.to_lowercase()),
            (Some(x), Some(y)) => x.cmp(y),
            // MariaDB puts them first, PostgreSQL last.
            (None, Some(_)) => if self.world.maria() { Ordering::Less } else { Ordering::Greater },
            (Some(_), None) => if self.world.maria() { Ordering::Greater } else { Ordering::Less },
            (None, None) => Ordering::Equal,
        }
    }

    fn aggregate(&self, name: &str, args: &[Expr], at: usize, on: On<'_>) -> Result<Value, Fault> {
        let On::All(rows) = on else { return Err(Fault::TooHard) };
        let [arg] = args else { return Err(Fault::NoFunction(name.to_owned(), at, Vec::new())) };
        if *arg == Expr::Star { return if name == "count" { Ok(Value::new(rows.len(), Kind::Long)) } else { Err(Fault::TooHard) }; }
        let values = rows.iter().map(|row| self.value(arg, On::Row(row))).collect::<Result<Vec<_>, _>>()?;
        let kind = values.first().map_or(Kind::Text, |value| value.kind);
        let there = values.into_iter().filter(|value| value.text.is_some());
        Ok(match name {
            "count" => Value::new(there.count(), Kind::Long),
            "max" => there.max_by(|a, b| self.order(a, b)).unwrap_or(Value::null(kind)),
            "min" => there.min_by(|a, b| self.order(a, b)).unwrap_or(Value::null(kind)),
            _ if matches!(kind, Kind::Int | Kind::Long | Kind::Serial) => {
                let sum = there.filter_map(|value| value.text?.parse::<i64>().ok()).try_fold(0_i64, i64::checked_add);
                Value::new(sum.ok_or(Fault::TooHard)?, Kind::Long)
            }
            _ => return Err(Fault::TooHard),
        })
    }

    fn cast(&self, value: Value, kind: &str) -> Result<Value, Fault> {
        let kind = match kind.to_ascii_lowercase().as_str() {
            "text" | "char" | "nchar" | "varchar" | "binary" | "bpchar" => Kind::Text,
            "int" | "int4" | "integer" if !self.world.maria() => Kind::Int,
            "bool" | "boolean" => return Ok(Value { text: value.text.as_deref().map(|text| if ["t", "true", "on", "yes", "1", "y"].contains(&text) { "t" } else { "f" }.to_owned()), kind: Kind::Flag }),
            "int" | "int4" | "integer" | "signed" | "unsigned" | "int8" | "bigint" => Kind::Long,
            "numeric" | "decimal" => Kind::Money,
            "name" => Kind::Name,
            "regclass" if value.kind == Kind::Text => {
                self.worked(LOOKED_UP)?;
                let there = self.world.function("to_regclass", std::slice::from_ref(&value), 0)?;
                let missing = Fault::Own("42P01 named", format!("relation \"{}\" does not exist", value.text.unwrap_or_default()));
                return if there.text.is_some() { Ok(there) } else { Err(missing) };
            }
            _ => return Err(Fault::TooHard),
        };
        match (&value.text, kind) {
            (Some(text), Kind::Int | Kind::Long | Kind::Money) if text.trim().parse::<f64>().is_err() => if self.world.maria() { Ok(Value::new(number(text), kind)) } else { Err(Fault::NoNumber(kind, text.clone())) },
            _ => Ok(Value { text: value.text, kind }),
        }
    }
}
