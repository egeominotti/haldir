//! A point in time as the programs that Haldir plays write it. All in UTC.

const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Seconds since 1970, with the ways to write them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment(u64);

impl Moment {
    pub const fn at(secs: u64) -> Self {
        Self(secs)
    }

    pub const fn secs(self) -> u64 {
        self.0
    }

    pub const fn before(self, secs: u64) -> Self {
        Self(self.0.saturating_sub(secs))
    }

    pub const fn after(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Year, month and day (days to civil date after Howard Hinnant).
    fn date(self) -> (u64, u64, u64) {
        let days = self.0 / 86_400 + 719_468;
        let (era, doe) = (days / 146_097, days % 146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + u64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1)
    }

    fn month_name(month: u64) -> &'static str {
        usize::try_from(month.saturating_sub(1)).ok().and_then(|at| MONTHS.get(at)).copied().unwrap_or("Jan")
    }

    /// `10:28:05`
    pub fn time(self) -> String {
        format!("{:02}:{:02}:{:02}", self.0 / 3_600 % 24, self.0 / 60 % 60, self.0 % 60)
    }

    /// `2026-12-30`
    pub fn day(self) -> String {
        let (year, month, day) = self.date();
        format!("{year:04}-{month:02}-{day:02}")
    }

    /// `2026-12-30T10:28:05Z`
    pub fn iso(self) -> String {
        format!("{}T{}Z", self.day(), self.time())
    }

    /// `2026-12-30 10:28:05`
    pub fn sql(self) -> String {
        format!("{} {}", self.day(), self.time())
    }

    /// `30-Dec-2026 10:28:05`, as in the error log of PHP.
    pub fn php(self) -> String {
        let (year, month, day) = self.date();
        format!("{day:02}-{}-{year:04} {}", Self::month_name(month), self.time())
    }

    /// `Dec 30 10:28:05`
    pub fn syslog(self) -> String {
        let (_, month, day) = self.date();
        format!("{} {day:>2} {}", Self::month_name(month), self.time())
    }

    fn weekday(self) -> &'static str {
        usize::try_from(self.0 / 86_400 % 7).ok().and_then(|at| DAYS.get(at)).copied().unwrap_or("Thu")
    }

    /// `Wed, 30 Dec 2026 10:28:05 GMT`
    pub fn http(self) -> String {
        let (year, month, day) = self.date();
        format!("{}, {day:02} {} {year:04} {} GMT", self.weekday(), Self::month_name(month), self.time())
    }

    /// `Wed Dec 30 10:28:05 UTC 2026`, as `date` prints it.
    pub fn unix(self) -> String {
        let (year, _, _) = self.date();
        format!("{} {} UTC {year:04}", self.weekday(), self.syslog())
    }

    /// `Dec 30 10:28`, or `Dec 30  2025` for what is not within half a year before `now`, as in `ls -l`.
    pub fn listed(self, now: Self) -> String {
        let (year, month, day) = self.date();
        let half_a_year = 31_556_952 / 2;
        if self <= now && now.0 - self.0 < half_a_year {
            return self.syslog().get(..12).unwrap_or("").to_owned();
        }
        format!("{} {day:>2}  {year:04}", Self::month_name(month))
    }
}
