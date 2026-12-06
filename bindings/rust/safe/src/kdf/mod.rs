// SPDX-License-Identifier: GPL-2.0-or-later
//! Key derivation functions.

#[cfg(tc_hkdf)]
pub mod hkdf;

#[cfg(tc_sskdf)]
pub mod sskdf;
