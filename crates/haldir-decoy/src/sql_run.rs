//! Answers a `SELECT` of one table.

use std::cmp::Ordering;

use haldir_core::KeySet;

use crate::sql_budget::Budget;
use crate::sql_parse::{Clause, Expr, Fault, Item, Select};
use crate::sql_table::{Cell, Column, Kind, Table};

/// More than the widest table of the catalogs has.
const MAX_COLUMNS: usize = 200;

/// What a database knows besides its tables.
pub(crate) trait World {
    fn maria(&self) -> bool;
    fn table(&self, schema: Option<&str>, name: &str, at: usize) -> Result<Table, Fault>;
    fn variable(&self, name: &str) -> Option<Value>;
    /// A function of single values. `at` is its place in the question.
    fn function(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault>;
    /// What this message may still cost.
    fn budget(&self) -> &Budget;
    fn keys_in(&self, text: &str) -> KeySet;
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Value {
    pub(crate) text: Cell,
    pub(crate) kind: Kind,
    /// Keys of the visitor that this was made of.
    pub(crate) keys: KeySet,
}

impl Value {
    pub(crate) fn of(text: Cell, kind: Kind) -> Self {
        Self { text, kind, keys: KeySet::NONE }
    }

    pub(crate) fn new(text: impl ToString, kind: Kind) -> Self {
        Self::of(Some(text.to_string()), kind)
    }

    pub(crate) fn null(kind: Kind) -> Self {
        Self::of(None, kind)
    }

    pub(crate) fn flag(on: Option<bool>, maria: bool) -> Self {
        let text = on.map(|on| match (maria, on) { (true, true) => "1", (true, false) => "0", (false, true) => "t", (false, false) => "f" }.to_owned());
        Self::of(text, if maria { Kind::Int } else { Kind::Flag })
    }

    fn is_true(&self) -> Option<bool> {
        let text = self.text.as_deref()?;
        Some(text == "t" || text == "true" || number(text) != 0.0)
    }
}

/// The number at the beginning of a text, as MariaDB reads it.
pub(crate) fn number(text: &str) -> f64 {
    let end = text.char_indices().find(|(at, c)| !(c.is_ascii_digit() || *c == '.' || *at == 0 && *c == '-')).map_or(text.len(), |(at, _)| at);
    // More digits than this are beyond every number.
    text.get(..end.min(400)).and_then(|digits| digits.parse().ok()).unwrap_or(0.0)
}

pub(crate) struct Shown {
    pub(crate) name: String,
    /// The column of the table that is shown here, with its place.
    pub(crate) source: Option<usize>,
    pub(crate) kind: Kind,
}

#[derive(Default)]
pub(crate) struct Output {
    pub(crate) table: Option<Table>,
    pub(crate) columns: Vec<Shown>,
    pub(crate) rows: Vec<Vec<Cell>>,
    /// The keys in each row, or nothing if there are none in any.
    pub(crate) keys: Vec<KeySet>,
}

/// One row, or all rows for a question that counts them.
#[derive(Clone, Copy)]
enum On<'r> {
    Row(&'r [Cell]),
    All(&'r [Vec<Cell>]),
}

struct Run<'w> {
    world: &'w dyn World,
    columns: &'w [Column],
    may_hold_keys: bool,
}

pub(crate) fn run(world: &dyn World, select: &Select) -> Result<Output, Fault> {
    let table = select.table.as_ref().filter(|name| !(world.maria() && name.eq_ignore_ascii_case("dual")))
        .map(|name| world.table(select.schema.as_deref(), name, select.table_at)).transpose()?;
    let mut table = table;
    if let Some(table) = &table {
        for other in &select.joined {
            if !table.holds.contains(&other.as_str()) {
                world.table(None, other, 0)?;
                return Err(Fault::TooHard);
            }
        }
    }
    let rows = table.as_mut().map_or_else(|| vec![Vec::new()], |table| std::mem::take(&mut table.rows));
    let run = Run { world, columns: table.as_ref().map_or(&[], |table| &table.columns), may_hold_keys: table.as_ref().is_some_and(|table| table.may_hold_keys) };

    let mut items: Vec<(Item, Option<usize>)> = Vec::new();
    for item in &select.items {
        if item.expr != Expr::Star {
            run.check(&item.expr, Clause::Select)?;
            items.push((item.clone(), run.source(&item.expr)));
            continue;
        }
        if table.is_none() { return Err(Fault::NoTables); }
        for (at, column) in run.columns.iter().enumerate() {
            if !column.known { return Err(Fault::TooHard); }
            let expr = Expr::Column(column.name.clone(), 0);
            items.push((Item { expr, alias: Some(column.name.clone()), text: column.name.clone() }, Some(at)));
        }
    }
    if items.len() > MAX_COLUMNS { return Err(Fault::TooHard); }
    if let Some(filter) = &select.filter { run.check(filter, Clause::Where)?; }

    let mut kept = Vec::new();
    for row in rows {
        let fits = match &select.filter {
            Some(filter) => run.value(filter, On::Row(&row))?.is_true() == Some(true),
            None => true,
        };
        if fits { kept.push(row); }
    }
    let counts = items.iter().any(|(item, _)| has_aggregate(&item.expr));
    // A number stands for a column of the answer, and so does its new name.
    let order: Vec<(&Expr, bool)> = select.order.iter().map(|(expr, down)| {
        let place = match expr {
            Expr::Number(number) => number.parse::<usize>().ok().and_then(|number| items.get(number.checked_sub(1)?)),
            Expr::Column(name, _) if run.place(name).is_none() => items.iter().find(|(item, _)| item.alias.as_deref() == Some(name)),
            _ => None,
        };
        (place.map_or(expr, |(item, _)| &item.expr), *down)
    }).collect();
    for (expr, _) in &order { run.check(expr, Clause::Order)?; }
    if !order.is_empty() && !counts {
        let (mut keyed, mut bytes) = (Vec::with_capacity(kept.len()), 0);
        for row in kept {
            let keys = order.iter().map(|(expr, _)| run.value(expr, On::Row(&row)).map(Side::of)).collect::<Result<Vec<_>, _>>()?;
            bytes += keys.iter().map(|key| key.text().len()).sum::<usize>();
            keyed.push((keys, row));
        }
        run.worked(cost_of_order(keyed.len() * order.len(), bytes))?;
        keyed.sort_by(|(a, _), (b, _)| {
            a.iter().zip(b).zip(&order).map(|((a, b), (_, down))| {
                let order = a.cmp(b, world.maria());
                if *down { order.reverse() } else { order }
            }).find(|order| order.is_ne()).unwrap_or(Ordering::Equal)
        });
        kept = keyed.into_iter().map(|(_, row)| row).collect();
    }

    let project = |on: On<'_>| items.iter().map(|(item, _)| run.value(&item.expr, on)).collect::<Result<Vec<_>, _>>();
    let (offset, limit) = (select.offset, select.limit.unwrap_or(usize::MAX));
    let mut found = if counts { vec![project(On::All(&kept))?] } else {
        // Rows that nobody gets are not computed, unless it has to be known which of them are the same.
        let (skip, take) = if select.distinct { (0, usize::MAX) } else { (offset, limit) };
        kept.iter().skip(skip).take(take).map(|row| project(On::Row(row))).collect::<Result<Vec<_>, _>>()?
    };
    // `LIMIT 0` takes the rows away, not the kinds of their columns.
    let kinds = found.first().map(|row| row.iter().map(|value| value.kind).collect::<Vec<_>>());
    if select.distinct {
        let mut seen = std::collections::HashSet::new();
        found.retain(|row| seen.insert(row.iter().map(|value| value.text.clone()).collect::<Vec<_>>()));
    }
    if select.distinct || counts { found = found.into_iter().skip(offset).take(limit).collect(); }
    let size: usize = found.iter().flatten().map(|value| 8 + value.text.as_ref().map_or(0, String::len)).sum();
    world.budget().answer(size)?;
    let empty: Vec<Cell> = vec![None; run.columns.len()];
    let kinds = kinds.unwrap_or_else(|| items.iter().map(|(item, _)| run.value(&item.expr, On::Row(&empty)).map_or(Kind::Text, |value| value.kind)).collect());
    let columns = items.iter().zip(kinds).map(|((item, source), kind)| {
        let name = item.alias.clone().unwrap_or_else(|| if world.maria() { name_in_maria(item) } else { name_in_postgres(&item.expr).to_owned() });
        Shown { name, source: *source, kind: source.and_then(|at| run.columns.get(at)).map_or(kind, |column| column.kind) }
    }).collect();
    let keys = if run.may_hold_keys { found.iter().map(|row| row.iter().fold(KeySet::NONE, |keys, value| keys.and(value.keys))).collect() } else { Vec::new() };
    let rows = found.into_iter().map(|row| row.into_iter().map(|value| value.text).collect()).collect();
    Ok(Output { table, columns, rows, keys })
}

fn name_in_maria(item: &Item) -> String {
    match &item.expr {
        Expr::Column(name, _) | Expr::Text(name) if !item.text.starts_with("0x") => name.clone(),
        Expr::Null => "NULL".to_owned(),
        Expr::Flag(on) => if *on { "TRUE" } else { "FALSE" }.to_owned(),
        _ => item.text.clone(),
    }
}

fn name_in_postgres(expr: &Expr) -> &str {
    match expr {
        Expr::Column(name, _) | Expr::Call(name, ..) => if name == "current_database" { "current_database" } else { name },
        Expr::Cast(inner, kind) => match name_in_postgres(inner) {
            "?column?" => match kind.as_str() {
                "int" | "integer" => "int4",
                "bigint" => "int8",
                "boolean" => "bool",
                "decimal" => "numeric",
                "char" => "bpchar",
                kind => kind,
            },
            name => name,
        },
        Expr::Case(..) => "case",
        Expr::Flag(_) => "bool",
        _ => "?column?",
    }
}

fn is_aggregate(name: &str) -> bool {
    matches!(name, "count" | "max" | "min" | "sum")
}

fn has_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Call(name, args, _) => is_aggregate(name) || args.iter().any(has_aggregate),
        Expr::Binary(_, a, b) | Expr::Like(a, b, _) => has_aggregate(a) || has_aggregate(b),
        Expr::Between(inner, ends) => has_aggregate(inner) || has_aggregate(&ends.0) || has_aggregate(&ends.1),
        Expr::Not(inner) | Expr::IsNull(inner) | Expr::Cast(inner, _) => has_aggregate(inner),
        Expr::In(inner, list) => has_aggregate(inner) || list.iter().any(has_aggregate),
        Expr::Case(subject, branches, other) => subject.iter().chain(other).any(|expr| has_aggregate(expr)) || branches.iter().any(|(a, b)| has_aggregate(a) || has_aggregate(b)),
        _ => false,
    }
}

mod compare;
mod numbers;
mod patterns;
mod values;

use compare::{Side, cost_of_order};
pub(crate) use numbers::computed;
