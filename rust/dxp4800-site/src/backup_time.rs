//! `backup_time` declaration normalization (contract-validation side).
//!
//! The Private `backup_time` declaration value is parsed here, with the
//! `time` crate as the only time parser, and normalized to the RFC 3339
//! time-of-day shape `HH:MM:SS[.frac](Z|±HH:MM)` that the LDAP entrypoint
//! interprets. A declaration the `time` crate cannot parse is refused
//! loud; the shell side holds no time parser of its own and accepts only
//! the normalized shape.
//!
//! A missing UTC offset means UTC: a bare `17:00` normalizes to
//! `17:00:00Z` (so a `02:00+09:00` JST declaration and a bare `17:00`
//! fire at the same instant). Normalization is a pure string function of
//! the declaration, so it is independent of the process `TZ`.

use time::format_description::FormatItem;
use time::macros::format_description;

/// Parsed declaration: wall time plus a fixed UTC offset (zero = UTC).
struct Parsed {
    time: time::Time,
    offset: time::UtcOffset,
}

/// Candidate `time` formats for the wall-clock half, extended first.
/// Every spelling below is parsed by the `time` crate itself; the table
/// only enumerates which ISO 8601 time-of-day shapes are admitted
/// (colons, basic form, seconds, fractional seconds with `.` or `,`).
fn time_formats() -> Vec<Vec<FormatItem<'static>>> {
    // NOTE: `format_description!` produces `'static` items, which we
    // clone into owned vectors per call (cheap: a handful of items).
    vec![
        format_description!("[hour]:[minute]:[second].[subsecond]").to_vec(),
        format_description!("[hour]:[minute]:[second]").to_vec(),
        format_description!("[hour]:[minute]").to_vec(),
        format_description!("[hour][minute][second]").to_vec(),
        format_description!("[hour][minute]").to_vec(),
    ]
}

/// Candidate `time` formats for the UTC-offset half (`Z` is stripped
/// before this point, so only numeric offsets remain).
fn offset_formats() -> Vec<Vec<FormatItem<'static>>> {
    vec![
        format_description!("[offset_hour sign:mandatory]:[offset_minute]").to_vec(),
        format_description!("[offset_hour sign:mandatory][offset_minute]").to_vec(),
        format_description!("[offset_hour sign:mandatory]").to_vec(),
    ]
}

fn parse_wall(s: &str) -> Option<time::Time> {
    // A comma fractional separator is the same ISO 8601 instant as a
    // dot; offer the dotted spelling to the same `time` parser.
    let dotted = s.replace(',', ".");
    for cand in [&s.to_string(), &dotted] {
        for fmt in time_formats() {
            if let Ok(t) = time::Time::parse(cand, &fmt) {
                return Some(t);
            }
        }
    }
    None
}

fn parse_offset(s: &str) -> Option<time::UtcOffset> {
    for fmt in offset_formats() {
        if let Ok(o) = time::UtcOffset::parse(s, &fmt) {
            return Some(o);
        }
    }
    None
}

fn parse_declaration(raw: &str) -> Result<Parsed, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("backup_time: empty (leave it unset for no scheduled backup)".to_string());
    }
    if s.len() > 64 {
        return Err(format!("backup_time: too long ({s:?})"));
    }
    if s.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(format!(
            "backup_time: must be a single time-of-day token (got {s:?})"
        ));
    }
    // A trailing `Z` (either case) is the explicit UTC designator.
    let (core, zulu) = match s.strip_suffix(['Z', 'z']) {
        Some(rest) => (rest, true),
        None => (s, false),
    };
    if core.is_empty() {
        return Err(format!(
            "backup_time: bare designator without a time (got {raw:?})"
        ));
    }
    // Split a trailing numeric UTC offset from the wall time. `+`/`-`
    // never occur inside a time-of-day, so the last sign character (if
    // any, past the first byte so a leading sign cannot match) starts
    // the offset half. Both halves are still parsed by `time`.
    let split = core
        .char_indices()
        .rfind(|(_, c)| *c == '+' || *c == '-')
        .map(|(i, _)| i)
        .filter(|i| *i > 0);
    let (wall, off) = match split {
        Some(i) => (&core[..i], Some(&core[i..])),
        None => (core, None),
    };
    if zulu && off.is_some() {
        return Err(format!(
            "backup_time: conflicting zone designators (got {s:?})"
        ));
    }
    let time = parse_wall(wall)
        .ok_or_else(|| format!("backup_time: unparsable time-of-day (got {raw:?})"))?;
    let offset = match off {
        None => time::UtcOffset::UTC,
        Some(o) => {
            let parsed = parse_offset(o)
                .ok_or_else(|| format!("backup_time: unparsable UTC offset (got {raw:?})"))?;
            // Real-world UTC offsets stay within a day; refuse absurd
            // values loud instead of wrapping them.
            if parsed.whole_hours().abs() > 23 {
                return Err(format!(
                    "backup_time: UTC offset hour out of range (got {raw:?})"
                ));
            }
            parsed
        }
    };
    Ok(Parsed { time, offset })
}

/// Normalize a Private `backup_time` declaration to the RFC 3339
/// time-of-day shape `HH:MM:SS[.frac](Z|±HH:MM)`.
///
/// Accepted when the `time` crate parses the declaration: `HH:MM`,
/// `HH:MM:SS`, fractional seconds with `.` or `,`, basic forms
/// (`HHMM`, `HHMMSS`), and offsets `Z`, `±HH:MM`, `±HHMM`, `±HH`.
/// A missing offset is UTC (`17:00` becomes `17:00:00Z`). Anything else
/// is `Err` (loud refusal, never a silent default).
pub fn normalize_backup_time(raw: &str) -> Result<String, String> {
    let Parsed { time, offset } = parse_declaration(raw)?;
    let (hour, minute, second, nano) =
        (time.hour(), time.minute(), time.second(), time.nanosecond());
    let mut out = format!("{hour:02}:{minute:02}:{second:02}");
    if nano != 0 {
        let mut frac = format!("{nano:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push('.');
        out.push_str(&frac);
    }
    if offset == time::UtcOffset::UTC {
        out.push('Z');
    } else {
        let hours = offset.whole_hours();
        let minutes = (offset.whole_minutes() - i16::from(hours) * 60).abs();
        out.push_str(&format!(
            "{}{:02}:{:02}",
            if hours < 0 || (hours == 0 && offset.is_negative()) {
                '-'
            } else {
                '+'
            },
            hours.abs(),
            minutes
        ));
    }
    Ok(out)
}

/// Whether a normalized value is in the interpreter shape the LDAP
/// entrypoint accepts (`HH:MM:SS[.frac](Z|±HH:MM)`). Used by tests and
/// documentation; the entrypoint itself re-checks loud.
pub fn is_normalized(value: &str) -> bool {
    // Shape check only (the entrypoint computes from it); full
    // time-range validity was already established at normalization.
    let (wall, zone) = match value.strip_suffix('Z') {
        Some(w) => (w, None),
        None => {
            let Some(i) = value.rfind(['+', '-']) else {
                return false;
            };
            if i == 0 {
                return false;
            }
            (&value[..i], Some(&value[i..]))
        }
    };
    if time::Time::parse(
        wall,
        &format_description!("[hour]:[minute]:[second].[subsecond]"),
    )
    .is_err()
        && time::Time::parse(wall, &format_description!("[hour]:[minute]:[second]")).is_err()
    {
        return false;
    }
    match zone {
        None => true,
        Some(o) => time::UtcOffset::parse(
            o,
            &format_description!("[offset_hour sign:mandatory]:[offset_minute]"),
        )
        .is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_declaration_shapes_and_normalizes() {
        // (declaration, normalized RFC 3339 time-of-day)
        let cases = [
            ("02:00+09:00", "02:00:00+09:00"),
            ("17:00", "17:00:00Z"),
            ("18:30:09.57", "18:30:09.57Z"),
            ("18:30:09,57", "18:30:09.57Z"),
            ("02:00Z", "02:00:00Z"),
            ("02:00+0900", "02:00:00+09:00"),
            ("02:00+09", "02:00:00+09:00"),
            ("02:00-0930", "02:00:00-09:30"),
            ("183009", "18:30:09Z"),
            ("0230", "02:30:00Z"),
            (" 02:00+09:00 ", "02:00:00+09:00"),
            ("00:00", "00:00:00Z"),
            ("23:59:59.999999999", "23:59:59.999999999Z"),
        ];
        for (decl, want) in cases {
            assert_eq!(
                normalize_backup_time(decl).as_deref(),
                Ok(want),
                "declaration {decl:?}"
            );
            assert!(is_normalized(want), "normalized shape {want:?}");
        }
    }

    #[test]
    fn bare_time_is_utc() {
        // 17:00 with no offset is 17:00 UTC, i.e. 02:00 JST: both spell
        // the same instant, only the zone label differs.
        assert_eq!(normalize_backup_time("17:00").as_deref(), Ok("17:00:00Z"));
        assert_eq!(
            normalize_backup_time("02:00+09:00").as_deref(),
            Ok("02:00:00+09:00")
        );
    }

    #[test]
    fn rejects_bad_values_loud() {
        for bad in [
            "",
            "   ",
            "25:00",
            "02:00+25:00",
            "02:00+09:60",
            "02:00+09:00Z",
            "tomorrow",
            "02:00 tomorrow",
            "2026-01-01T02:00:00",
            "02",
            "2:00",
            "02:00:61",
            "--:--",
            "02:00\n03:00",
            "02:00:00+09:00:00",
        ] {
            assert!(
                normalize_backup_time(bad).is_err(),
                "must refuse {bad:?} loud"
            );
        }
    }

    #[test]
    fn normalization_is_tz_independent() {
        // Pure string function: the process TZ must not move the result.
        let decls = ["02:00+09:00", "17:00", "18:30:09.57", "183009"];
        for tz in ["UTC", "Pacific/Kiritimati", "America/New_York"] {
            unsafe { std::env::set_var("TZ", tz) };
            for d in decls {
                let got = normalize_backup_time(d).expect("must parse");
                assert!(is_normalized(&got), "TZ={tz} declaration {d:?} -> {got:?}");
            }
        }
        unsafe { std::env::remove_var("TZ") };
        assert_eq!(
            normalize_backup_time("02:00+09:00").as_deref(),
            Ok("02:00:00+09:00")
        );
        assert_eq!(normalize_backup_time("17:00").as_deref(), Ok("17:00:00Z"));
        assert_eq!(
            normalize_backup_time("18:30:09.57").as_deref(),
            Ok("18:30:09.57Z")
        );
    }
}
