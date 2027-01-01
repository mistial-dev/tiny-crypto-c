// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_time)]

use tiny_crypto_rust::{x509::UtcTime, Error};

#[test]
fn accepts_gregorian_leap_days_and_checks_clock_fields() {
    let time = UtcTime::new(2000, 2, 29, 23, 59, 59).unwrap();
    assert_eq!(time.date(), (2000, 2, 29));
    assert_eq!(time.time(), (23, 59, 59));
    assert_eq!(UtcTime::new(1900, 2, 29, 0, 0, 0), Err(Error::Invalid));
    assert_eq!(UtcTime::new(2000, 2, 29, 23, 59, 60), Err(Error::Invalid));
    assert_eq!(UtcTime::new(0, 1, 1, 0, 0, 0), Err(Error::Invalid));
}

#[cfg(tc_capability = "x509-time-compare")]
#[test]
fn sorts_times_across_calendar_boundaries() {
    let before = UtcTime::new(1999, 12, 31, 23, 59, 59).unwrap();
    let after = UtcTime::new(2000, 1, 1, 0, 0, 0).unwrap();
    let mut dates = [after, before];
    dates.sort();
    assert_eq!(dates, [before, after]);
}

#[cfg(tc_capability = "x509-time-unix")]
#[test]
fn preserves_signed_seconds_and_the_supported_year_range() {
    let unix = |year, month, day, hour, minute, second| {
        UtcTime::new(year, month, day, hour, minute, second)
            .unwrap()
            .to_unix_seconds()
    };
    assert_eq!(unix(1, 1, 1, 0, 0, 0), -62_135_596_800);
    assert_eq!(unix(1969, 12, 31, 23, 59, 59), -1);
    assert_eq!(unix(1970, 1, 1, 0, 0, 0), 0);
    assert_eq!(unix(9999, 12, 31, 23, 59, 59), 253_402_300_799);
}

#[cfg(tc_capability = "x509-time-valid-at")]
#[test]
fn validity_includes_both_endpoints_and_checks_their_order() {
    let start = UtcTime::new(2024, 2, 28, 0, 0, 0).unwrap();
    let end = UtcTime::new(2024, 2, 29, 23, 59, 58).unwrap();
    let after = UtcTime::new(2024, 2, 29, 23, 59, 59).unwrap();
    assert_eq!(
        start.is_within(start, end),
        Ok(tiny_crypto_rust::Verdict::Pass)
    );
    assert_eq!(
        end.is_within(start, end),
        Ok(tiny_crypto_rust::Verdict::Pass)
    );
    assert_eq!(
        after.is_within(start, end),
        Ok(tiny_crypto_rust::Verdict::Fail)
    );
    assert_eq!(start.is_within(end, start), Err(Error::Invalid));
}
