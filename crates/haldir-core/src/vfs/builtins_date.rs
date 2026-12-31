//! `date` for the present, in all the formats that people use.

use std::borrow::Cow;

use super::budget::ScanBudget;
use super::parser::{ok_output, push_bounded};
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",
];

/// Days of the year before each month.
const BEFORE_MONTH: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

/// The place and the long form of a name that `Moment` writes with three letters.
fn long_name(names: &[&'static str], short: &str) -> (usize, &'static str) {
    names.iter().copied().enumerate().find(|(_, name)| name.starts_with(short)).unwrap_or_default()
}

impl VirtualFs {
    /// `None` for what only a real `date` can do, such as reading a date.
    pub(super) fn cmd_date(&self, args: &[String], budget: &mut ScanBudget) -> Option<ShellOutput> {
        let args: Vec<&str> = args.iter().map(String::as_str).filter(|arg| !matches!(*arg, "-u" | "--utc" | "--universal")).collect();
        let format = match args.as_slice() {
            [] => return Some(ok_output(&format!("{}\n", self.now.unix()))),
            ["-R" | "--rfc-email"] => "%a, %d %b %Y %H:%M:%S %z",
            ["-I" | "--iso-8601"] => "%F",
            ["-Is" | "-Iseconds" | "--iso-8601=seconds"] => "%FT%T%:z",
            [format] => format.strip_prefix('+')?,
            _ => return None,
        };
        let mut out = self.dated(format, budget)?;
        let _ = push_bounded(&mut out, "\n", MAX_SHELL_OUTPUT_BYTES);
        Some(ShellOutput { stdout: out, stderr: String::new(), exit_code: 0 })
    }

    fn dated(&self, format: &str, budget: &mut ScanBudget) -> Option<String> {
        let (day, time, unix) = (self.now.day(), self.now.time(), self.now.unix());
        fn part(text: &str, from: usize, to: usize) -> &str {
            text.get(from..to).unwrap_or("")
        }
        let number = |text: &str, from: usize| text.get(from..from + 2).and_then(|two| two.parse::<u64>().ok()).unwrap_or(0);
        let (weekday, weekday_name) = long_name(&DAYS, part(&unix, 0, 3));
        let (month, month_name) = long_name(&MONTHS, part(&unix, 4, 7));
        let hour = number(&time, 0);
        let of_twelve = (hour + 11) % 12 + 1;
        let mut nanos: Option<String> = None;
        let mut out = String::new();
        let mut rest = format;
        while let Some((before, after)) = rest.split_once('%') {
            if !budget.spend(before.len().min(MAX_SHELL_OUTPUT_BYTES))
                || !push_bounded(&mut out, before, MAX_SHELL_OUTPUT_BYTES)
            {
                return Some(out);
            }
            let mut taken = 1;
            let piece: Cow<'_, str> = match after.chars().next()? {
                'Y' => Cow::Borrowed(part(&day, 0, 4)),
                'C' => Cow::Borrowed(part(&day, 0, 2)),
                'y' => Cow::Borrowed(part(&day, 2, 4)),
                'm' => Cow::Borrowed(part(&day, 5, 7)),
                'd' => Cow::Borrowed(part(&day, 8, 10)),
                'e' => Cow::Owned(format!("{:>2}", number(&day, 8))),
                'F' => Cow::Borrowed(&day),
                'T' | 'X' => Cow::Borrowed(&time),
                'R' => Cow::Borrowed(part(&time, 0, 5)),
                'H' => Cow::Borrowed(part(&time, 0, 2)),
                'k' => Cow::Owned(format!("{hour:>2}")),
                'I' => Cow::Owned(format!("{of_twelve:02}")),
                'l' => Cow::Owned(format!("{of_twelve:>2}")),
                'M' => Cow::Borrowed(part(&time, 3, 5)),
                'S' => Cow::Borrowed(part(&time, 6, 8)),
                'N' => Cow::Borrowed(
                    nanos
                        .get_or_insert_with(|| {
                            format!(
                                "{:03}{:06}",
                                self.now_ms % 1_000,
                                self.host.company.number(&format!("nanoseconds {}", self.now_ms), 0, 1_000_000)
                            )
                        })
                        .as_str(),
                ),
                'p' => Cow::Borrowed(if hour < 12 { "AM" } else { "PM" }),
                'P' => Cow::Borrowed(if hour < 12 { "am" } else { "pm" }),
                'a' => Cow::Borrowed(part(&unix, 0, 3)),
                'A' => Cow::Borrowed(weekday_name),
                'b' | 'h' => Cow::Borrowed(part(&unix, 4, 7)),
                'B' => Cow::Borrowed(month_name),
                'u' => Cow::Owned((if weekday == 0 { 7 } else { weekday }).to_string()),
                'w' => Cow::Owned(weekday.to_string()),
                'j' => {
                    let is_leap = part(&day, 0, 4).parse().is_ok_and(|year: u64| year.is_multiple_of(4));
                    let before = BEFORE_MONTH.get(month).copied().unwrap_or(0) + u64::from(is_leap && month > 1);
                    Cow::Owned(format!("{:03}", before + number(&day, 8)))
                }
                's' => Cow::Owned(self.now.secs().to_string()),
                'Z' => Cow::Borrowed("UTC"),
                'z' => Cow::Borrowed("+0000"),
                'c' => Cow::Owned(format!(
                    "{} {} {:>2} {time} {}",
                    part(&unix, 0, 3),
                    part(&unix, 4, 7),
                    number(&day, 8),
                    part(&day, 0, 4)
                )),
                'x' | 'D' => Cow::Owned(format!("{}/{}/{}", part(&day, 5, 7), part(&day, 8, 10), part(&day, 2, 4))),
                'r' => Cow::Owned(format!(
                    "{of_twelve:02}:{}:{} {}",
                    part(&time, 3, 5),
                    part(&time, 6, 8),
                    if hour < 12 { "AM" } else { "PM" }
                )),
                'n' => Cow::Borrowed("\n"),
                't' => Cow::Borrowed("\t"),
                ':' if after.starts_with(":z") => {
                    taken = 2;
                    Cow::Borrowed("+00:00")
                }
                '%' => Cow::Borrowed("%"),
                _ => return None,
            };
            if !budget.spend(piece.len().max(1))
                || !push_bounded(&mut out, &piece, MAX_SHELL_OUTPUT_BYTES)
            {
                return Some(out);
            }
            rest = after.get(taken..)?;
        }
        if budget.spend(rest.len().min(MAX_SHELL_OUTPUT_BYTES)) {
            let _ = push_bounded(&mut out, rest, MAX_SHELL_OUTPUT_BYTES);
        }
        Some(out)
    }
}
