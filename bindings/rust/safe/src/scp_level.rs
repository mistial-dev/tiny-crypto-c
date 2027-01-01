// SPDX-License-Identifier: GPL-2.0-or-later

/// The secure messaging requested in EXTERNAL AUTHENTICATE. SCP01 has no
/// response protection, and SCP02 has no response encryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SecurityLevel {
    /// No command or response protection requested.
    None = 0x00,
    /// Authenticate commands.
    CommandMac = 0x01,
    /// Authenticate and encrypt commands.
    CommandEncryption = 0x03,
    /// Authenticate both commands and responses.
    CommandAndResponseMac = 0x11,
    /// Encrypt commands and authenticate both directions.
    CommandEncryptionAndResponseMac = 0x13,
    /// Authenticate and encrypt both directions.
    CommandAndResponseEncryption = 0x33,
}
