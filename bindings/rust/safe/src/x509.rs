// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 certificate utilities.

use crate::{status, Error};
use tiny_crypto_c_sys as sys;

/// Validated Gregorian UTC time with one-second precision.
///
/// Years run from 1 through 9999. Construct with [UtcTime::new]; leap
/// seconds and local time zones are outside this representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UtcTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl UtcTime {
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, Error> {
        let time = Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        };
        status(unsafe { sys::tc_x509_time_check(&time.native()) })?;
        Ok(time)
    }

    /// Calendar date as year, month and day.
    pub const fn date(self) -> (u16, u8, u8) {
        (self.year, self.month, self.day)
    }

    /// Clock time as hour, minute and second.
    pub const fn time(self) -> (u8, u8, u8) {
        (self.hour, self.minute, self.second)
    }

    fn native(self) -> sys::TC_X509_time {
        sys::TC_X509_time {
            year: self.year.into(),
            month: self.month,
            day: self.day,
            hour: self.hour,
            minute: self.minute,
            second: self.second,
        }
    }

    /// Seconds since 1970-01-01 00:00:00 UTC. Earlier dates are negative.
    #[cfg(tc_capability = "x509-time-unix")]
    pub fn to_unix_seconds(self) -> i64 {
        let mut seconds = 0;
        status(unsafe { sys::TC_X509_time_to_unix(&self.native(), &mut seconds) })
            .expect("validated UTC time");
        seconds
    }

    /// Test an inclusive validity period. Reversed endpoints return [Error::Invalid].
    #[cfg(tc_capability = "x509-time-valid-at")]
    pub fn is_within(self, starts_at: Self, ends_at: Self) -> Result<bool, Error> {
        let mut within = 0;
        status(unsafe {
            sys::tc_x509_time_window(
                &self.native(),
                0,
                &starts_at.native(),
                &ends_at.native(),
                &mut within,
            )
        })?;
        Ok(within != 0)
    }
}

#[cfg(tc_capability = "x509-time-compare")]
impl Ord for UtcTime {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let mut order = 0;
        status(unsafe { sys::TC_X509_time_compare(&self.native(), &other.native(), &mut order) })
            .expect("validated UTC times");
        order.cmp(&0)
    }
}

#[cfg(tc_capability = "x509-time-compare")]
impl PartialOrd for UtcTime {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
