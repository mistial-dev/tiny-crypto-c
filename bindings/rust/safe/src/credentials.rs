// SPDX-License-Identifier: GPL-2.0-or-later
//! Codecs for credential identifiers and barcode data.

#[cfg(tc_aamva)]
pub mod aamva;
#[cfg(tc_fascn)]
pub mod fascn;
#[cfg(any(tc_twic_uuid, tc_twic_tpk, tc_twic_crypto))]
pub mod twic;
