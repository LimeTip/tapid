/// Parse an RFC 3339 UTC timestamp (`Z` suffix) to Unix seconds, ignoring
/// fractional seconds. OSV requires UTC timestamps; other forms return `None`.
pub(crate) fn rfc3339_utc_seconds(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || !value.ends_with('Z') || !value.is_ascii() {
        return None;
    }
    let number = |range: std::ops::Range<usize>| value.get(range)?.parse::<u64>().ok();
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let fraction = &value[19..value.len() - 1];
    if !(fraction.is_empty()
        || (fraction.len() > 1
            && fraction.starts_with('.')
            && fraction[1..].bytes().all(|b| b.is_ascii_digit())))
    {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let days_in_month = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=days_in_month).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from civil, Howard Hinnant's algorithm, restricted to post-epoch dates.
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::rfc3339_utc_seconds;

    #[test]
    fn parses_utc_timestamps_with_and_without_fractions() {
        assert_eq!(rfc3339_utc_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            rfc3339_utc_seconds("2026-10-17T02:55:38.085813876Z"),
            Some(1_792_205_738)
        );
        assert_eq!(
            rfc3339_utc_seconds("2024-02-29T12:00:00Z"),
            Some(1_709_208_000)
        );
    }

    #[test]
    fn rejects_offsets_and_malformed_values() {
        for value in [
            "2024-01-01T00:00:00+01:00",
            "2024-01-01 00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2024-01-01T00:00:00.Z",
            "1969-12-31T23:59:59Z",
            "",
        ] {
            assert_eq!(rfc3339_utc_seconds(value), None, "{value}");
        }
    }
}
