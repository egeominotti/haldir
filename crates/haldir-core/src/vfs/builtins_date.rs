//! `date` for the present, in all the formats that people use.

use super::parser::ok_output;
use super::{ShellOutput, VirtualFs};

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
    pub(super) fn cmd_date(&self, args: &[String]) -> Option<ShellOutput> {
        let args: Vec<&str> = args.iter().map(String::as_str).filter(|arg| !matches!(*arg, "-u" | "--utc" | "--universal")).collect();
        let format = match args.as_slice() {
            [] => return Some(ok_output(&format!("{}\n", self.now.unix()))),
            ["-R" | "--rfc-email"] => "%a, %d %b %Y %H:%M:%S %z",
            ["-I" | "--iso-8601"] => "%F",
            ["-Is" | "-Iseconds" | "--iso-8601=seconds"] => "%FT%T%:z",
            [format] => format.strip_prefix('+')?,
            _ => return None,
        };
        Some(ok_output(&(self.dated(format)? + "\n")))
    }

    fn dated(&self, format: &str) -> Option<String> {
        let (day, time, unix) = (self.now.day(), self.now.time(), self.now.unix());
        let part = |text: &str, from: usize, to: usize| text.get(from..to).unwrap_or("").to_owned();
        let number = |text: &str, from: usize| text.get(from..from + 2).and_then(|two| two.parse::<u64>().ok()).unwrap_or(0);
        let (weekday, weekday_name) = long_name(&DAYS, unix.get(..3).unwrap_or(""));
        let (month, month_name) = long_name(&MONTHS, unix.get(4..7).unwrap_or(""));
        let hour = number(&time, 0);
        let of_twelve = (hour + 11) % 12 + 1;
        let mut out = String::new();
        let mut rest = format;
        while let Some((before, after)) = rest.split_once('%') {
            out.push_str(before);
            let mut taken = 1;
            out.push_str(&match after.chars().next()? {
                'Y' => part(&day, 0, 4),
                'C' => part(&day, 0, 2),
                'y' => part(&day, 2, 4),
                'm' => part(&day, 5, 7),
                'd' => part(&day, 8, 10),
                'e' => format!("{:>2}", number(&day, 8)),
                'F' => day.clone(),
                'T' | 'X' => time.clone(),
                'R' => part(&time, 0, 5),
                'H' => part(&time, 0, 2),
                'k' => format!("{hour:>2}"),
                'I' => format!("{of_twelve:02}"),
                'l' => format!("{of_twelve:>2}"),
                'M' => part(&time, 3, 5),
                'S' => part(&time, 6, 8),
                'N' => format!("{:03}{:06}", self.now_ms % 1_000, self.host.company.number(&format!("nanoseconds {}", self.now_ms), 0, 1_000_000)),
                'p' => if hour < 12 { "AM" } else { "PM" }.to_owned(),
                'P' => if hour < 12 { "am" } else { "pm" }.to_owned(),
                'a' => part(&unix, 0, 3),
                'A' => weekday_name.to_owned(),
                'b' | 'h' => part(&unix, 4, 7),
                'B' => month_name.to_owned(),
                'u' => (if weekday == 0 { 7 } else { weekday }).to_string(),
                'w' => weekday.to_string(),
                'j' => {
                    let is_leap = part(&day, 0, 4).parse().is_ok_and(|year: u64| year.is_multiple_of(4));
                    let before = BEFORE_MONTH.get(month).copied().unwrap_or(0) + u64::from(is_leap && month > 1);
                    format!("{:03}", before + number(&day, 8))
                }
                's' => self.now.secs().to_string(),
                'Z' => "UTC".to_owned(),
                'z' => "+0000".to_owned(),
                'c' => self.dated("%a %b %e %T %Y")?,
                'x' | 'D' => self.dated("%m/%d/%y")?,
                'r' => self.dated("%I:%M:%S %p")?,
                'n' => "\n".to_owned(),
                't' => "\t".to_owned(),
                ':' if after.starts_with(":z") => {
                    taken = 2;
                    "+00:00".to_owned()
                }
                '%' => "%".to_owned(),
                _ => return None,
            });
            rest = after.get(taken..)?;
        }
        Some(out + rest)
    }
}
