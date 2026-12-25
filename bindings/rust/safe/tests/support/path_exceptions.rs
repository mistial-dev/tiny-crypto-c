// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_rust::x509::path::PathExceptions;

/// The exceptions among native `TC_X509_PATH_*` flag bits. Bits outside them
/// are left to the caller.
pub fn from_flags(flags: u32) -> PathExceptions {
    [
        PathExceptions::ALLOW_PROFILE_VIOLATIONS,
        PathExceptions::ALLOW_EXPIRED_ANCHOR,
        PathExceptions::ALLOW_NON_CA_ANCHOR,
        PathExceptions::ALLOW_SHA1,
        PathExceptions::ALLOW_WEAK_KEYS,
        PathExceptions::ALLOW_NONCRITICAL_CONSTRAINTS,
    ]
    .into_iter()
    .filter(|exception| flags & exception.bits() != 0)
    .fold(PathExceptions::NONE, |all, exception| all | exception)
}
