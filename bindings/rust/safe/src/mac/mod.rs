// SPDX-License-Identifier: GPL-2.0-or-later
//! Message authentication codes.

#[cfg(any(tc_aes_cmac_generate, tc_aes_cmac_verify))]
pub mod cmac;
#[cfg(tc_hmac)]
pub mod hmac;

#[cfg(any(tc_capability = "kmac256-generate", tc_capability = "kmac256-verify"))]
pub mod kmac256;
