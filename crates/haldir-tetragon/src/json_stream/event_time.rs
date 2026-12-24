use std::borrow::Cow;

use serde::Deserialize;

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow, default)]
    time: Option<Cow<'a, str>>,
}

/// Unix milliseconds of the top-level `time` of a Tetragon JSON event, if it has a valid one.
pub(super) fn event_time_ms(line: &str) -> Option<u64> {
    let envelope: Envelope<'_> = serde_json::from_str(line).ok()?;
    parse_rfc3339_ms(&envelope.time?)
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`, from 1970 on.
fn parse_rfc3339_ms(text: &str) -> Option<u64> {
    let (date, rest) = text.split_at_checked(10)?;
    let (clock, rest) = rest.strip_prefix(['T', 't', ' '])?.split_at_checked(8)?;
    let [year, month, day] = fields(date, '-')?;
    let [hour, minute, second] = fields(clock, ':')?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let (fraction, zone) = match rest.strip_prefix('.') {
        Some(tail) => tail.split_at(tail.find(|c: char| !c.is_ascii_digit())?),
        None => ("", rest),
    };
    let millis = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0i64, |acc, digit| acc * 10 + i64::from(digit - b'0'));
    let offset_secs = match zone.split_at_checked(1)? {
        ("Z" | "z", "") => 0,
        (sign @ ("+" | "-"), hhmm) => {
            let [h, m] = fields(hhmm, ':')?;
            let secs = h * 3_600 + m * 60;
            if sign == "+" { secs } else { -secs }
        }
        _ => return None,
    };

    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from((secs - offset_secs) * 1_000 + millis).ok()
}

/// Splits `text` into exactly `N` unsigned numbers of at most four digits.
fn fields<const N: usize>(text: &str, separator: char) -> Option<[i64; N]> {
    let mut out = [0; N];
    let mut parts = text.split(separator);
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Days from 1970-01-01 in the Gregorian calendar, with years counted from March so that the leap
/// day comes last.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    365 * year + year / 4 - year / 100 + year / 400 + day_of_year - 719_468
}

#[cfg(test)]
mod tests {
    use super::{event_time_ms, parse_rfc3339_ms};

    #[test]
    fn parses_the_formats_go_writes() {
        let cases = [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:00:00Z", 951_825_600_000),
            ("2024-12-31T23:59:59.9Z", 1_735_689_599_900),
            ("2026-01-01T00:00:00.123456789Z", 1_767_225_600_123),
            ("2026-01-01T01:30:00.5+01:30", 1_767_225_600_500),
            ("2025-12-31T19:00:00-05:00", 1_767_225_600_000),
        ];
        for (text, want) in cases {
            assert_eq!(parse_rfc3339_ms(text), Some(want), "{text}");
        }
    }

    #[test]
    fn anything_else_has_no_time() {
        for text in [
            "", "Z", "2026-01-01", "2026-01-01T00:00:00", "2026-13-01T00:00:00Z", "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.5", "2026-01-01T00:00:00+0100", "2026-01-01T00:00:00Zx",
            "1969-12-31T23:59:59Z", "+026-01-01T00:00:00Z", "2026-01-0\u{e9}T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_ms(text), None, "{text}");
        }
        assert_eq!(event_time_ms(r#"{"process_exec":{}}"#), None);
        assert_eq!(event_time_ms(r#"{"time":7}"#), None);
        assert_eq!(event_time_ms("not json"), None);
        assert_eq!(event_time_ms(r#"{"a":{"time":"x"},"time":"1970-01-01T00:00:01Z"}"#), Some(1_000));
    }
}
