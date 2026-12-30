//! Comparing two values. What a comparison needs of a value is computed once, however often it is compared.

use std::cell::OnceCell;
use std::cmp::Ordering;

use super::{Run, Value, number};
use crate::sql_parse::Fault;
use crate::sql_table::Kind;

pub(super) struct Side {
    pub(super) value: Value,
    folded: OnceCell<String>,
    number: OnceCell<f64>,
    is_number: OnceCell<bool>,
}

impl Side {
    pub(super) fn of(value: Value) -> Self {
        Self { value, folded: OnceCell::new(), number: OnceCell::new(), is_number: OnceCell::new() }
    }

    pub(super) fn text(&self) -> &str {
        self.value.text.as_deref().unwrap_or_default()
    }

    fn is_null(&self) -> bool {
        self.value.text.is_none()
    }

    /// MariaDB does not care about capital letters and about spaces at the end.
    fn folded(&self) -> &str {
        self.folded.get_or_init(|| self.text().trim_end_matches(' ').to_lowercase())
    }

    fn number(&self) -> f64 {
        *self.number.get_or_init(|| number(self.text()))
    }

    fn is_number(&self) -> bool {
        *self.is_number.get_or_init(|| self.text().trim().parse::<f64>().is_ok())
    }

    pub(super) fn cmp(&self, other: &Self, maria: bool) -> Ordering {
        match (self.is_null(), other.is_null()) {
            (false, false) if self.value.kind.is_number() || other.value.kind.is_number() => self.number().partial_cmp(&other.number()).unwrap_or(Ordering::Equal),
            (false, false) if maria => self.folded().cmp(other.folded()),
            (false, false) => self.text().cmp(other.text()),
            // MariaDB puts them first, PostgreSQL last.
            (true, false) => if maria { Ordering::Less } else { Ordering::Greater },
            (false, true) => if maria { Ordering::Greater } else { Ordering::Less },
            (true, true) => Ordering::Equal,
        }
    }
}

/// What it costs to put so many keys with so many bytes in order.
pub(super) fn cost_of_order(count: usize, bytes: usize) -> usize {
    (bytes + 32 * count).saturating_mul(2 * (count.max(1).ilog2() as usize + 1))
}

impl Run<'_> {
    /// `None` if one of them is `NULL`.
    pub(super) fn compared(&self, a: &Side, b: &Side) -> Result<Option<Ordering>, Fault> {
        self.worked(a.text().len() + b.text().len())?;
        if a.is_null() || b.is_null() { return Ok(None); }
        // PostgreSQL reads a text as a value of the other type and refuses one that is none.
        if !self.world.maria() {
            for (one, other) in [(a, b), (b, a)] {
                if one.value.kind != Kind::Text { continue; }
                if other.value.kind.is_number() && !one.is_number() {
                    // The error shows the text.
                    self.world.budget().show(one.value.keys);
                    return Err(Fault::NoNumber(other.value.kind, one.text().to_owned()));
                }
                if other.value.kind == Kind::Flag {
                    let on = ["t", "true", "on", "yes", "1", "y"].contains(&one.text().to_ascii_lowercase().as_str());
                    let order = on.cmp(&(other.text() == "t"));
                    return Ok(Some(if std::ptr::eq(one, a) { order } else { order.reverse() }));
                }
            }
        }
        Ok(Some(a.cmp(b, self.world.maria())))
    }

    pub(super) fn equal(&self, a: &Side, b: &Side) -> Result<Option<bool>, Fault> {
        Ok(self.compared(a, b)?.map(Ordering::is_eq))
    }
}
