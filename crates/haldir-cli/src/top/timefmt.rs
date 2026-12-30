use crate::report::render::civil_from_days;

const DAY_SECS: u64 = 86_400;
const ALMOST_A_YEAR_MS: u64 = 300 * DAY_SECS * 1_000;

/// `HH:MM:SS` in UTC.
pub(crate) fn format_clock_hms(unix_ms: u64) -> String {
    let secs = (unix_ms / 1_000) % DAY_SECS;
    format!("{:02}:{:02}:{:02}", secs / 3_600, (secs % 3_600) / 60, secs % 60)
}

/// `YYYY-MM-DD HH:MM:SS` in UTC.
pub(crate) fn format_full_time(unix_ms: u64) -> String {
    let (y, m, d) = date(unix_ms);
    format!("{y:04}-{m:02}-{d:02} {}", format_clock_hms(unix_ms))
}

/// Time of day for something that happened today (UTC), otherwise month and day as well: a bare
/// `22:13:30` from three days ago reads as tonight. The year only if month and day may mislead.
pub(crate) fn format_event_time(unix_ms: u64, now_ms: u64) -> String {
    if unix_ms / 1_000 / DAY_SECS == now_ms / 1_000 / DAY_SECS {
        return format_clock_hms(unix_ms);
    }
    if unix_ms.abs_diff(now_ms) > ALMOST_A_YEAR_MS {
        return format_full_time(unix_ms);
    }
    let (_, m, d) = date(unix_ms);
    format!("{m:02}-{d:02} {}", format_clock_hms(unix_ms))
}

/// `14:32` in UTC, with month and day if it is not today.
pub fn format_minute(unix_ms: u64, now_ms: u64) -> String {
    let full = format_event_time(unix_ms, now_ms);
    full.get(..full.len().saturating_sub(3)).map(str::to_owned).unwrap_or(full)
}

/// A span of time as people say it: `40 s`, `52 min`, `1 h 20 min`, `23 h`, `3 days`. Rounded down.
pub fn format_span(ms: u64) -> String {
    let secs = ms / 1_000;
    let (minutes, hours) = (secs / 60, secs / 3_600);
    match hours {
        0 if minutes == 0 => format!("{secs} s"),
        0 => format!("{minutes} min"),
        1..10 if minutes % 60 > 0 => format!("{hours} h {} min", minutes % 60),
        1..48 => format!("{hours} h"),
        _ => format!("{} days", hours / 24),
    }
}

pub(crate) fn format_elapsed(total_secs: u64) -> String {
    if total_secs >= 3_600 {
        format!("{}h{:02}m", total_secs / 3_600, (total_secs % 3_600) / 60)
    } else if total_secs >= 60 {
        format!("{}m{:02}s", total_secs / 60, total_secs % 60)
    } else {
        format!("{total_secs}s")
    }
}

fn date(unix_ms: u64) -> (i64, u64, u64) {
    // Clamped to year 9999 so a corrupt timestamp cannot widen the column.
    civil_from_days((unix_ms / 1_000 / DAY_SECS).min(2_932_896) as i64)
}
