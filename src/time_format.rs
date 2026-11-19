// SPDX-License-Identifier: AGPL-3.0-only
//! Locale-independent UTC formatting for observed and application timestamps.
/// Parse the three HTTP date wire formats, including the RFC850 rolling century rule.
pub fn http_date(value: &str, reference: u64) -> Option<i64> {
    if !value.is_ascii() || value.len() > 100 {
        return None;
    }
    let (weekday, month, day, year, time) = if let Some((weekday, remaining)) =
        value.split_once(',')
    {
        let parts: Vec<_> = remaining.split_whitespace().collect();
        if parts.len() == 5 && parts[4] == "GMT" && parts[2].len() == 4 {
            (
                weekday,
                parts[1],
                parts[0],
                parts[2].parse::<i32>().ok()?,
                parts[3],
            )
        } else if parts.len() == 3 && parts[2] == "GMT" {
            let date: Vec<_> = parts[0].split('-').collect();
            if date.len() != 3 || date[2].len() != 2 || !date[2].bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let reference_year = unix_utc(reference).get(..4)?.parse::<i32>().ok()?;
            let mut year = reference_year / 100 * 100 + date[2].parse::<i32>().ok()?;
            if year > reference_year + 50 {
                year -= 100;
            }
            (weekday, date[1], date[0], year, parts[1])
        } else {
            return None;
        }
    } else {
        let parts: Vec<_> = value.split_whitespace().collect();
        if parts.len() != 5 || parts[4].len() != 4 {
            return None;
        }
        (
            parts[0],
            parts[1],
            parts[2],
            parts[4].parse::<i32>().ok()?,
            parts[3],
        )
    };
    if !(1601..=9999).contains(&year)
        || day.is_empty()
        || day.len() > 2
        || !day.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let day = day.parse::<i64>().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| *name == month)? as i64
        + 1;
    let days = civil_days(year, month, day)?;
    let weekday_index = (days + 4).rem_euclid(7) as usize;
    if weekday != ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][weekday_index]
        && weekday
            != [
                "Sunday",
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Saturday",
            ][weekday_index]
    {
        return None;
    }
    Some(days * 86400 + clock_seconds(time)?)
}

fn civil_days(year: i32, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = if month == 2 {
        if leap { 29 } else { 28 }
    } else if [4, 6, 9, 11].contains(&month) {
        30
    } else {
        31
    };
    if !(1..=month_days).contains(&day) {
        return None;
    }
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_part = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_part + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146097 + day_of_era - 719468)
}

fn clock_seconds(time: &str) -> Option<i64> {
    if time.len() != 8 {
        return None;
    }
    let clock: Vec<_> = time.split(':').collect();
    if clock.len() != 3
        || clock
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hour = clock[0].parse::<i64>().ok()?;
    let minute = clock[1].parse::<i64>().ok()?;
    let second = clock[2].parse::<i64>().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(hour * 3600 + minute * 60 + second)
}

/// Parse the RFC 3339 timestamps emitted in Go report JSON, at second precision.
pub(crate) fn report_timestamp(value: &str) -> Option<i64> {
    if !value.is_ascii() || value.len() > 35 {
        return None;
    }
    let (date, rest) = value.split_once('T')?;
    let parts: Vec<_> = date.split('-').collect();
    if parts.len() != 3
        || parts.iter().map(|part| part.len()).ne([4, 2, 2])
        || parts.iter().any(|p| !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let days = civil_days(
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    )?;
    let clock = clock_seconds(rest.get(..8)?)?;
    let suffix = rest.get(8..)?;
    let zone = if let Some(fraction) = suffix.strip_prefix('.') {
        let end = fraction.find(|c: char| !c.is_ascii_digit())?;
        if !(1..=9).contains(&end) {
            return None;
        }
        fraction.get(end..)?
    } else {
        suffix
    };
    let offset = if zone == "Z" {
        0
    } else {
        let sign = match zone.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        if zone.len() != 6 {
            return None;
        }
        sign * clock_seconds(&format!("{}:00", &zone[1..]))?
    };
    Some(days * 86400 + clock - offset)
}
pub fn unix_utc(seconds: impl Into<i128>) -> String {
    let seconds = seconds.into();
    let days = seconds.div_euclid(86400);
    let time = seconds.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let day_of_era = (z - era * 146097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era as i128 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 {
        month_part + 3
    } else {
        month_part - 9
    };
    let year = year + i128::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn http_dates_support_wire_formats_and_reject_invalid_calendar_values() {
        for date in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(http_date(date, 1792660000), Some(784111777));
        }
        assert_eq!(
            unix_utc(http_date("Thu, 29 Feb 2024 23:59:59 GMT", 0).unwrap()),
            "2024-02-29 23:59:59"
        );
        for bad in [
            "Wed, 29 Feb 2023 12:00:00 GMT",
            "Thu, 29 Feb 2024 24:00:00 GMT",
            "Thu, 29 Feb 2024 12:00:00 UTC",
            "Fri, 29 Feb 2024 12:00:00 GMT",
            "Thu, 29 Feb 2024 12:00:00 GMT garbage",
        ] {
            assert!(http_date(bad, 0).is_none(), "accepted {bad}");
        }
    }
    #[test]
    fn epochs_and_negative_timestamps_are_formatted_in_utc() {
        assert_eq!(unix_utc(0), "1970-01-01 00:00:00");
        assert_eq!(unix_utc(-1), "1969-12-31 23:59:59");
        assert_eq!(unix_utc(-2208988800_i64), "1900-01-01 00:00:00");
        assert_eq!(unix_utc(2147483647), "2038-01-19 03:14:07");
    }
}
