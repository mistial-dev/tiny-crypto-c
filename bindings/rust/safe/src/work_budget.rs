// SPDX-License-Identifier: GPL-2.0-or-later
use crate::Error;

/// A remaining work allowance in implementation work units.
///
/// Every bounded operation takes this type and charges it, including work
/// performed before a failure. Signature verification names it
/// [`SignatureBudget`](crate::x509::SignatureBudget).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkBudget {
    pub(crate) remaining: usize,
}

impl WorkBudget {
    /// Create a budget of `units` which successive operations can charge.
    pub const fn new(units: usize) -> Self {
        Self { remaining: units }
    }

    /// Work units left after completed and failed operations.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Charge work done by the caller, such as by a verifier callback.
    /// Exhaustion clears the remaining budget and returns [`Error::Limit`].
    pub fn charge(&mut self, units: usize) -> Result<(), Error> {
        match self.remaining.checked_sub(units) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(Error::Limit)
            }
        }
    }

    /// Lend the budget to a public-key engine, which counts in 32 bits.
    #[cfg(tc_has_execution)]
    pub(crate) fn steps(&mut self) -> Steps<'_> {
        let granted = u32::try_from(self.remaining).unwrap_or(u32::MAX);
        Steps {
            budget: self,
            granted,
            native: tiny_crypto_c_sys::TC_work_budget { remaining: granted },
        }
    }
}

// The public-key work costs are 32-bit values returned as `usize`.
#[cfg(tc_has_execution)]
const _: () = assert!(usize::BITS >= 32);

/// The native view of a [`WorkBudget`]. Dropping it charges the spent units.
#[cfg(tc_has_execution)]
pub(crate) struct Steps<'a> {
    budget: &'a mut WorkBudget,
    granted: u32,
    native: tiny_crypto_c_sys::TC_work_budget,
}

#[cfg(tc_has_execution)]
impl core::ops::Deref for Steps<'_> {
    type Target = tiny_crypto_c_sys::TC_work_budget;

    fn deref(&self) -> &Self::Target {
        &self.native
    }
}

#[cfg(tc_has_execution)]
impl core::ops::DerefMut for Steps<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.native
    }
}

#[cfg(tc_has_execution)]
impl Drop for Steps<'_> {
    fn drop(&mut self) {
        let spent = self.granted.saturating_sub(self.native.remaining);
        self.budget.remaining = self.budget.remaining.saturating_sub(spent as usize);
    }
}
