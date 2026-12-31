//! Sums and products, each as its database computes them.

use super::{Value, number};
use crate::sql_parse::Fault;
use crate::sql_table::Kind;

/// So many digits are exact here. The databases know more of them.
const MAX_DIGITS: usize = 17;

/// `+ - * / %`, and `DIV` of MariaDB.
pub(crate) fn computed(sign: &str, a: &Value, b: &Value, maria: bool) -> Result<Value, Fault> {
    if maria { in_maria(sign, a, b) } else { in_postgres(sign, a, b) }
}

/// The digits without their point, and how many of them stand behind it.
fn decimal(text: &str) -> Result<(i128, u32), Fault> {
    let (whole, behind) = text.split_once('.').unwrap_or((text, ""));
    if whole.len() + behind.len() > MAX_DIGITS + 1 { return Err(Fault::TooHard); }
    let digits = format!("{whole}{behind}").parse().map_err(|_| Fault::TooHard)?;
    Ok((digits, behind.len() as u32))
}

fn written(digits: i128, behind: u32) -> String {
    let sign = if digits < 0 { "-" } else { "" };
    let text = format!("{:0>1$}", digits.unsigned_abs(), behind as usize + 1);
    let (whole, rest) = text.split_at(text.len() - behind as usize);
    if behind == 0 { format!("{sign}{whole}") } else { format!("{sign}{whole}.{rest}") }
}

/// Digits stay exact, and the answer has as many behind the point as the more exact of both.
fn decimals(sign: &str, a: &str, b: &str) -> Result<(i128, u32), Fault> {
    let ((x, before), (y, after)) = (decimal(a)?, decimal(b)?);
    if sign == "*" {
        return Ok((x.checked_mul(y).ok_or(Fault::TooHard)?, before.checked_add(after).ok_or(Fault::TooHard)?));
    }
    let behind = before.max(after);
    let x = 10i128.checked_pow(behind - before).and_then(|scale| x.checked_mul(scale)).ok_or(Fault::TooHard)?;
    let y = 10i128.checked_pow(behind - after).and_then(|scale| y.checked_mul(scale)).ok_or(Fault::TooHard)?;
    let result = match sign { "+" => x.checked_add(y), "-" => x.checked_sub(y), _ => x.checked_rem(y) }.ok_or(Fault::TooHard)?;
    Ok((result, behind))
}

fn in_maria(sign: &str, a: &Value, b: &Value) -> Result<Value, Fault> {
    let is_text = |value: &Value| matches!(value.kind, Kind::Text | Kind::Varchar(_) | Kind::Null | Kind::DOUBLE);
    let is_exact = sign != "/" && [a, b].iter().all(|value| value.kind != Kind::Money);
    let kind = if sign == "DIV" || is_exact { Kind::Long } else { Kind::Money };
    let (Some(x), Some(y)) = (&a.text, &b.text) else { return Ok(Value::null(if is_text(a) || is_text(b) { Kind::DOUBLE } else { kind })) };
    if is_text(a) || is_text(b) {
        let (x, y) = (number(x), number(y));
        if matches!(sign, "/" | "%" | "DIV") && y == 0.0 { return Ok(Value::null(Kind::DOUBLE)); }
        let result = match sign { "+" => x + y, "-" => x - y, "*" => x * y, "/" => x / y, "%" => x % y, _ => (x / y).trunc() };
        return if result.abs() < 1e15 { Ok(Value::new(result + 0.0, Kind::DOUBLE)) } else { Err(Fault::TooHard) };
    }
    if is_exact {
        let (Ok(x), Ok(y)) = (x.parse::<i64>(), y.parse::<i64>()) else { return Err(Fault::TooHard) };
        if y == 0 && matches!(sign, "%" | "DIV") { return Ok(Value::null(Kind::Long)); }
        let result = match sign { "+" => x.checked_add(y), "-" => x.checked_sub(y), "*" => x.checked_mul(y), "%" => x.checked_rem(y), _ => x.checked_div(y) };
        let result = result.ok_or(Fault::TooHard)?;
        let is_short = a.kind == Kind::Int && b.kind == Kind::Int && i32::try_from(result).is_ok();
        return Ok(Value::new(result, if is_short { Kind::Int } else { Kind::Long }));
    }
    if !matches!(sign, "/" | "%" | "DIV") { return decimals(sign, x, y).map(|(digits, behind)| Value::new(written(digits, behind), kind)); }
    let ((over, before), (under, after)) = (decimal(x)?, decimal(y)?);
    if under == 0 { return Ok(Value::null(kind)); }
    if sign == "%" { return decimals(sign, x, y).map(|(digits, behind)| Value::new(written(digits, behind), kind)); }
    if sign == "DIV" {
        let left = 10i128.checked_pow(after).and_then(|scale| over.checked_mul(scale)).ok_or(Fault::TooHard)?;
        let right = 10i128.checked_pow(before).and_then(|scale| under.checked_mul(scale)).ok_or(Fault::TooHard)?;
        return Ok(Value::new(left.checked_div(right).ok_or(Fault::TooHard)?, kind));
    }
    // Four digits more than the first number has, rounded.
    let scale = after.checked_add(4).and_then(|exp| 10i128.checked_pow(exp)).ok_or(Fault::TooHard)?;
    let over = over.checked_mul(scale).ok_or(Fault::TooHard)?;
    let abs_under = under.checked_abs().ok_or(Fault::TooHard)?;
    let half = (abs_under / 2).checked_mul(over.signum()).ok_or(Fault::TooHard)?;
    let rounded = (over.checked_add(half).ok_or(Fault::TooHard)? / abs_under).checked_mul(under.signum()).ok_or(Fault::TooHard)?;
    let behind = before.checked_add(4).ok_or(Fault::TooHard)?;
    Ok(Value::new(written(rounded, behind), kind))
}

fn in_postgres(sign: &str, a: &Value, b: &Value) -> Result<Value, Fault> {
    // A text in the question takes the type of the other side.
    let open = |kind: Kind| matches!(kind, Kind::Text | Kind::Null);
    let kinds = match (open(a.kind), open(b.kind)) {
        (true, true) => return Err(Fault::TooHard),
        (true, false) => [b.kind, b.kind],
        (false, true) => [a.kind, a.kind],
        _ => [a.kind, b.kind],
    };
    if !kinds.iter().all(|kind| matches!(kind, Kind::Serial | Kind::Int | Kind::Long | Kind::Money)) { return Err(Fault::TooHard); }
    let is_exact = !kinds.contains(&Kind::Money);
    let [long_a, long_b] = kinds.map(|kind| kind != Kind::Int);
    let kind = if !is_exact { Kind::Money } else if long_a || long_b { Kind::Long } else { Kind::Int };
    let (Some(x), Some(y)) = (&a.text, &b.text) else { return Ok(Value::null(kind)) };
    if !is_exact {
        if matches!(sign, "/" | "%") && decimal(y)?.0 == 0 { return Err(Fault::Own("22012 div_var", "division by zero".to_owned())); }
        // How many digits a quotient has is a science of its own.
        if sign == "/" { return Err(Fault::TooHard); }
        return decimals(sign, x, y).map(|(digits, behind)| Value::new(written(digits, behind), kind));
    }
    let (Ok(x), Ok(y)) = (x.parse::<i64>(), y.parse::<i64>()) else { return Err(Fault::TooHard) };
    if y == 0 && matches!(sign, "/" | "%") { return Err(Fault::Own(by_zero(sign, long_a, long_b), "division by zero".to_owned())); }
    let result = match sign {
        "+" => x.checked_add(y),
        "-" => x.checked_sub(y),
        "*" => x.checked_mul(y),
        "/" => x.checked_div(y),
        _ => Some(x.checked_rem(y).unwrap_or(0)),
    };
    match result {
        Some(result) if kind == Kind::Long || i32::try_from(result).is_ok() => Ok(Value::new(result, kind)),
        _ => Err(Fault::Own(beyond(sign, long_a, long_b), format!("{} out of range", kind.in_postgres()))),
    }
}

/// Code and place of an error. Each pair of types has a function of its own in the source of PostgreSQL.
fn by_zero(sign: &str, long_a: bool, long_b: bool) -> &'static str {
    match (sign, long_a, long_b) {
        ("/", false, false) => "22012 int4div",
        ("/", true, false) => "22012 int84div",
        ("/", false, true) => "22012 int48div",
        ("/", true, true) => "22012 int8div",
        (_, false, false) => "22012 int4mod",
        _ => "22012 int8mod",
    }
}

fn beyond(sign: &str, long_a: bool, long_b: bool) -> &'static str {
    match (sign, long_a, long_b) {
        ("+", false, false) => "22003 int4pl",
        ("+", true, false) => "22003 int84pl",
        ("+", false, true) => "22003 int48pl",
        ("+", true, true) => "22003 int8pl",
        ("-", false, false) => "22003 int4mi",
        ("-", true, false) => "22003 int84mi",
        ("-", false, true) => "22003 int48mi",
        ("-", true, true) => "22003 int8mi",
        ("*", false, false) => "22003 int4mul",
        ("*", true, false) => "22003 int84mul",
        ("*", false, true) => "22003 int48mul",
        ("*", true, true) => "22003 int8mul",
        (_, false, false) => "22003 int4div_most",
        (_, true, false) => "22003 int84div_most",
        _ => "22003 int8div_most",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The question on the left, what the real one answers on the right.
    #[test]
    fn numbers_are_computed_as_in_each_database() {
        let value = |text: &str| match text {
            "null" => Value::null(Kind::Null),
            text if text.starts_with('\'') => Value::new(text.trim_matches('\''), Kind::Text),
            text => Value::new(text, if text.contains('.') { Kind::Money } else if text.parse::<i32>().is_ok() { Kind::Int } else { Kind::Long }),
        };
        let both = [("5 % 2", "1"), ("-5 % 2", "-1"), ("1.5 + 1", "2.5"), ("1.25 * 2", "2.50"), ("5.5 % 2", "1.5"), ("-1.5 + 1", "-0.5"), ("null + 1", "NULL"), ("'5' + 3", "8"), ("1.0 + 1", "2.0")];
        let maria = [
            ("10 / 2", "5.0000"), ("7 / 2", "3.5000"), ("-7 / 2", "-3.5000"), ("1 / 3", "0.3333"), ("2 / 3", "0.6667"), ("-2 / 3", "-0.6667"), ("2 / -3", "-0.6667"), ("1000000 / 7", "142857.1429"), ("10 / 0", "NULL"), ("5 % 0", "NULL"),
            ("7 DIV 2", "3"), ("-7 DIV 2", "-3"), ("7 DIV 0", "NULL"), ("10 / 4.0", "2.5000"), ("1.5 / 2", "0.75000"), ("'a' + 1", "1"), ("'5' / 2", "2.5"), ("2147483647 + 1", "2147483648"), ("7.5 DIV 2", "3"), ("1 / 1000000", "0.0000"),
        ];
        let postgres = [
            ("10 / 2", "5"), ("7 / 2", "3"), ("-7 / 2", "-3"), ("10 / 0", "22012 int4div"), ("5 % 0", "22012 int4mod"), ("3000000000 / 0", "22012 int84div"), ("3000000000 % 0", "22012 int8mod"), ("2147483647 + 1", "22003 int4pl"),
            ("-2147483648 / -1", "22003 int4div_most"), ("2147483647 + 3000000000", "5147483647"), ("9223372036854775807 + 1", "22003 int84pl"), ("1.5 / 0", "22012 div_var"),
        ];
        for (in_maria, list) in [(true, &both[..]), (false, &both[..]), (true, &maria[..]), (false, &postgres[..])] {
            for (question, answer) in list {
                let [a, sign, b] = question.split(' ').collect::<Vec<_>>().try_into().unwrap();
                let found = match computed(sign, &value(a), &value(b), in_maria) {
                    Ok(value) => value.text.unwrap_or("NULL".to_owned()),
                    Err(Fault::Own(code, _)) => code.to_owned(),
                    Err(fault) => format!("{fault:?}"),
                };
                assert_eq!(found, *answer, "{question}, maria {in_maria}");
            }
        }
    }

    #[test]
    fn maria_decimal_division_overflow_returns_too_hard() {
        let a = Value::new("999999999999999999", Kind::Long);
        let b = Value::new("0.00000000000000001", Kind::Money);
        assert_eq!(computed("/", &a, &b, true), Err(Fault::TooHard));
    }
}
