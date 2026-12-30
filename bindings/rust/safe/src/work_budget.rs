// SPDX-License-Identifier: GPL-2.0-or-later

/// A remaining work allowance in native `usize` units. Each operation charges
/// it, including work performed before a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBudget(pub(crate) usize);

impl WorkBudget {
    /// Create a budget measured in implementation work units.
    pub const fn new(units: usize) -> Self {
        Self(units)
    }

    /// Work units remaining after completed and failed operations.
    pub const fn remaining(&self) -> usize {
        self.0
    }

    #[cfg(tc_piv_certificate_decode)]
    pub(crate) fn remaining_mut(&mut self) -> &mut usize {
        &mut self.0
    }
}
