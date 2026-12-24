//! UTC timestamps in Python-`isoformat(timespec="seconds")` shape.
//!
//! Emits `YYYY-MM-DDTHH:MM:SS+00:00`, byte-compatible with
//! `datetime.now(timezone.utc).isoformat(timespec="seconds")` so ledger
//! lines interop with the Python implementation. Implemented directly
//! over [`SystemTime`] with the civil-from-days algorithm (Howard
//! Hinnant) — no chrono dependency.

use std::time::{SystemTime, UNIX_EPOCH};

/// Format unix seconds as an ISO-8601 UTC timestamp with second
/// precision, e.g. `2026-12-24T12:14:00+00:00`.
pub fn format_unix_seconds(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3_600;
    let mm = (sod % 3_600) / 60;
    let ss = sod % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        y, m, d, hh, mm, ss
    )
}

/// Current UTC time in the same shape.
pub fn utc_now_iso_seconds() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_seconds(secs)
}

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    if m <= 2 {
        y += 1;
    }
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch() {
        assert_eq!(format_unix_seconds(0), "1970-01-01T00:00:00+00:00");
    }

    #[test]
    fn known_instants() {
        assert_eq!(
            format_unix_seconds(1_798_085_640),
            "2026-12-24T04:14:00+00:00"
        );
        assert_eq!(
            format_unix_seconds(1_735_689_600),
            "2025-01-01T00:00:00+00:00"
        );
    }

    #[test]
    fn leap_day() {
        assert_eq!(
            format_unix_seconds(1_709_208_000),
            "2024-02-29T12:00:00+00:00"
        );
    }

    #[test]
    fn shape_matches_python_isoformat() {
        let s = utc_now_iso_seconds();
        let b = s.as_bytes();
        assert_eq!(b.len(), 25);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
        assert!(s.ends_with("+00:00"));
    }
}
