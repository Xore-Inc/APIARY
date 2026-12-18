//! Display formatting for the dashboard (apiary-dashboard#578, Xore
//! 2026-12-11): the backend formats every value the dashboard shows, so the
//! dashboard only renders. Times follow the operator's preferences (time
//! zone, 12/24-hour clock, relative or absolute), read from their
//! preference record; the raw value always travels next to the formatted
//! one, so a full-record view can show both.
//!
//! The strings match what the dashboard's own formatter (`src/lib/format.ts`,
//! `Intl.DateTimeFormat('en-GB')`) printed before the move, so a page reads
//! the same whichever side formatted it:
//! - absolute: `11 Dec, 18:28:44 UTC` (`11 Dec, 06:28:44 pm CET` on a 12-hour clock);
//! - relative: `just now`, `5 min ago`, `3 h ago`, `2 d ago`, `in 4 h`, then
//!   the day (`11 Dec`) past 30 days;
//! - a missing or unreadable time: `—`.
//!
//! The "browser" time zone (the preference's default) is the zone the
//! operator's browser reports, which only the browser knows: the dashboard
//! passes it as `tz`, and without one the time reads in UTC, as the
//! dashboard's server render always did.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde_json::Value;

/// What a time cell shows when the value is missing or does not parse.
pub const UNKNOWN_TIME: &str = "—";

/// How one operator reads times.
#[derive(Debug, Clone, PartialEq)]
pub struct TimeDisplay {
    /// None is UTC.
    zone: Option<Tz>,
    hour12: bool,
    relative: bool,
}

impl Default for TimeDisplay {
    /// The preference record's own defaults for a zone nobody named: UTC,
    /// a 24-hour clock, relative timestamps.
    fn default() -> Self {
        TimeDisplay { zone: None, hour12: false, relative: true }
    }
}

/// An IANA zone name, or None for anything else (UTC included: it needs no
/// conversion). Never panics on input the caller controls.
fn zone_of(name: &str) -> Option<Tz> {
    let name = name.trim();
    if name.is_empty() || name.eq_ignore_ascii_case("utc") || name.len() > 64 {
        return None;
    }
    name.parse::<Tz>().ok()
}

impl TimeDisplay {
    /// From the `preferences` object of the operator's record (`timezone`,
    /// `clock`, `timestamps`) and the zone the browser reported (`tz`), which
    /// the "browser" preference stands for.
    pub fn from_preferences(preferences: &Value, browser_zone: Option<&str>) -> Self {
        let text = |key: &str| preferences.get(key).and_then(Value::as_str).unwrap_or("");
        let zone = match text("timezone") {
            "" | "browser" => browser_zone.and_then(zone_of),
            named => zone_of(named),
        };
        TimeDisplay {
            zone,
            hour12: text("clock") == "h12",
            relative: text("timestamps") != "absolute",
        }
    }

    /// The fixed form used by tests and by callers with no operator.
    pub fn absolute_utc() -> Self {
        TimeDisplay { zone: None, hour12: false, relative: false }
    }

    fn parse(iso: &str) -> Option<DateTime<Utc>> {
        let iso = iso.trim();
        if iso.is_empty() {
            return None;
        }
        DateTime::parse_from_rfc3339(iso).map(|t| t.with_timezone(&Utc)).ok().or_else(|| {
            // Producers that drop the offset write a naive UTC time.
            chrono::NaiveDateTime::parse_from_str(iso, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|t| t.and_utc())
        })
    }

    fn render(&self, at: DateTime<Utc>, pattern: &str, with_zone: bool) -> String {
        match self.zone {
            Some(zone) => {
                let local = at.with_timezone(&zone);
                let text = local.format(pattern).to_string();
                if with_zone { format!("{text} {}", local.format("%Z")) } else { text }
            }
            None => {
                let text = at.format(pattern).to_string();
                if with_zone { format!("{text} UTC") } else { text }
            }
        }
    }

    /// `11 Dec, 18:28:44 UTC`, whatever the relative-time preference.
    pub fn absolute(&self, iso: &str) -> String {
        let Some(at) = Self::parse(iso) else { return UNKNOWN_TIME.into() };
        let pattern = if self.hour12 { "%d %b, %I:%M:%S %P" } else { "%d %b, %H:%M:%S" };
        self.render(at, pattern, true)
    }

    /// `11 Dec`.
    pub fn day(&self, iso: &str) -> String {
        let Some(at) = Self::parse(iso) else { return UNKNOWN_TIME.into() };
        self.render(at, "%d %b", false)
    }

    /// `08:05` (`08:05 am` on a 12-hour clock): a time of day, its zone in the column header.
    pub fn clock(&self, iso: &str) -> String {
        let Some(at) = Self::parse(iso) else { return UNKNOWN_TIME.into() };
        self.render(at, if self.hour12 { "%I:%M %P" } else { "%H:%M" }, false)
    }

    /// The zone's short name (`UTC`, `CET`) for a column header.
    pub fn zone_label(&self) -> String {
        match self.zone {
            Some(zone) => Utc::now().with_timezone(&zone).format("%Z").to_string(),
            None => "UTC".into(),
        }
    }

    /// `5 min ago`, `in 3 h`, or the day past 30 days, against `now`.
    pub fn relative_at(&self, iso: &str, now: DateTime<Utc>) -> String {
        let Some(at) = Self::parse(iso) else { return UNKNOWN_TIME.into() };
        let signed = (now - at).num_milliseconds() as f64 / 1000.0;
        let signed = signed.round() as i64;
        let seconds = signed.abs();
        if seconds < 45 {
            return "just now".into();
        }
        let say = |amount: String| if signed < 0 { format!("in {amount}") } else { format!("{amount} ago") };
        let minutes = (seconds as f64 / 60.0).round() as i64;
        if minutes < 60 {
            return say(format!("{minutes} min"));
        }
        let hours = (minutes as f64 / 60.0).round() as i64;
        if hours < 24 {
            return say(format!("{hours} h"));
        }
        let days = (hours as f64 / 24.0).round() as i64;
        if days < 30 { say(format!("{days} d")) } else { self.day(iso) }
    }

    /// A timestamp as the operator prefers it: relative or absolute.
    pub fn date_time(&self, iso: &str) -> String {
        self.date_time_at(iso, Utc::now())
    }

    pub fn date_time_at(&self, iso: &str, now: DateTime<Utc>) -> String {
        if self.relative { self.relative_at(iso, now) } else { self.absolute(iso) }
    }
}

/// A length of time as the dashboard prints it: `850 ms`, `12.5 s`,
/// `5 m 3 s`, `2 h 10 m`, `3 d 4 h` (the two largest units, the smaller
/// dropped when it is zero).
pub fn duration_ms(ms: i64) -> String {
    if ms <= 0 {
        return "0 ms".into();
    }
    if ms < 1000 {
        return format!("{ms} ms");
    }
    if ms < 60_000 {
        let seconds = (ms as f64 / 100.0).round() / 10.0;
        return if seconds.fract() == 0.0 { format!("{} s", seconds as i64) } else { format!("{seconds} s") };
    }
    const UNITS: [(&str, i64); 4] = [("d", 86_400_000), ("h", 3_600_000), ("m", 60_000), ("s", 1000)];
    let at = UNITS.iter().position(|(_, size)| ms >= *size).unwrap_or(UNITS.len() - 1);
    let (big, big_size) = UNITS[at];
    let whole = ms / big_size;
    match UNITS.get(at + 1) {
        Some((small, small_size)) if (ms - whole * big_size) / small_size > 0 => {
            format!("{whole} {big} {} {small}", (ms - whole * big_size) / small_size)
        }
        _ => format!("{whole} {big}"),
    }
}

/// Mebibytes as gigabytes with one decimal: `17.6 GB`.
pub fn gib_from_mib(mib: i64) -> String {
    format!("{:.1} GB", mib as f64 / 1024.0)
}

/// A size in bytes as the dashboard prints it: `512 B`, `4.0 KB`, `5.0 MB`
/// (binary multiples, one decimal).
pub fn bytes(value: u64) -> String {
    const KIB: f64 = 1024.0;
    match value {
        0..1024 => format!("{value} B"),
        1024..1_048_576 => format!("{:.1} KB", value as f64 / KIB),
        _ => format!("{:.1} MB", value as f64 / (KIB * KIB)),
    }
}

/// A count as the dashboard prints it: `1,234`.
pub fn count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sizes_read_as_the_list_prints_them() {
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(4096), "4.0 KB");
        assert_eq!(bytes(5_267_459), "5.0 MB");
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-11T18:00:00Z").unwrap().with_timezone(&Utc)
    }

    #[test]
    fn absolute_reads_like_the_dashboard_did() {
        let utc = TimeDisplay::absolute_utc();
        assert_eq!(utc.absolute("2026-12-11T08:05:09Z"), "11 Dec, 08:05:09 UTC");
        let berlin = TimeDisplay::from_preferences(&json!({"timezone": "Europe/Berlin", "clock": "h12", "timestamps": "absolute"}), None);
        assert_eq!(berlin.absolute("2026-12-11T20:05:09Z"), "11 Dec, 09:05:09 pm CET");
        assert_eq!(berlin.date_time("2026-12-11T20:05:09Z"), "11 Dec, 09:05:09 pm CET");
    }

    #[test]
    fn the_browser_zone_is_the_one_the_browser_reported() {
        let prefs = json!({"timezone": "browser", "timestamps": "absolute"});
        let tokyo = TimeDisplay::from_preferences(&prefs, Some("Asia/Tokyo"));
        assert_eq!(tokyo.absolute("2026-12-11T00:00:00Z"), "11 Dec, 09:00:00 JST");
        // No zone reported, or one that is not a zone: UTC, never a panic.
        assert_eq!(TimeDisplay::from_preferences(&prefs, None).absolute("2026-12-11T00:00:00Z"), "11 Dec, 00:00:00 UTC");
        assert_eq!(TimeDisplay::from_preferences(&prefs, Some("Mars/Base")).absolute("2026-12-11T00:00:00Z"), "11 Dec, 00:00:00 UTC");
    }

    #[test]
    fn relative_steps_match_the_dashboard() {
        let d = TimeDisplay::default();
        assert_eq!(d.relative_at("2026-12-11T17:59:30Z", now()), "just now");
        assert_eq!(d.relative_at("2026-12-11T17:55:00Z", now()), "5 min ago");
        assert_eq!(d.relative_at("2026-12-11T15:00:00Z", now()), "3 h ago");
        assert_eq!(d.relative_at("2026-12-09T18:00:00Z", now()), "2 d ago");
        assert_eq!(d.relative_at("2026-12-11T22:00:00Z", now()), "in 4 h");
        assert_eq!(d.relative_at("2026-10-01T18:00:00Z", now()), "01 Oct");
    }

    #[test]
    fn a_missing_or_broken_time_is_a_dash() {
        let d = TimeDisplay::default();
        assert_eq!(d.date_time(""), UNKNOWN_TIME);
        assert_eq!(d.date_time("yesterday"), UNKNOWN_TIME);
        assert_eq!(TimeDisplay::absolute_utc().absolute("2026-12-11T08:05:09.123"), "11 Dec, 08:05:09 UTC");
    }

    #[test]
    fn durations_read_like_the_dashboard() {
        assert_eq!(duration_ms(0), "0 ms");
        assert_eq!(duration_ms(850), "850 ms");
        assert_eq!(duration_ms(12_500), "12.5 s");
        assert_eq!(duration_ms(12_000), "12 s");
        assert_eq!(duration_ms(303_000), "5 m 3 s");
        assert_eq!(duration_ms(300_000), "5 m");
        assert_eq!(duration_ms(7_800_000), "2 h 10 m");
        assert_eq!(duration_ms(273_600_000), "3 d 4 h");
        assert_eq!(gib_from_mib(18_000), "17.6 GB");
    }

    #[test]
    fn counts_group_thousands() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1000), "1,000");
        assert_eq!(count(1234567), "1,234,567");
    }
}
