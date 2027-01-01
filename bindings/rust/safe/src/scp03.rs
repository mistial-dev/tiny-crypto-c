// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! GlobalPlatform SCP03 authentication and protected APDU exchange.
//!
//! Each stage borrows the caller's session storage exclusively and clears its
//! native key material on drop.

pub mod primitives;

#[cfg(tc_capability = "scp03-card-core")]
use crate::apdu::scp_command_parts;
#[cfg(tc_capability = "scp03-host-core")]
use crate::apdu::{command_from_scp, Response};
#[cfg(tc_capability = "scp03-host-core")]
use crate::apdu::{Channel, Transport};
use crate::{apdu::Command, buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::scp::KeyWidth;
pub use crate::scp_level::SecurityLevel;

/// The host role.
pub enum Host {}

crate::opaque_debug!([] Host, Host);
/// The card role.
pub enum Card {}

crate::opaque_debug!([] Card, Card);

/// A host with derived keys ready to send EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-host-core")]
pub struct HostHandshake<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-host-core")]
crate::opaque_debug!(['a] HostHandshake<'a>, HostHandshake);

/// A host awaiting the response to EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-host-core")]
pub struct PendingHostAuthentication<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-host-core")]
crate::opaque_debug!(['a] PendingHostAuthentication<'a>, PendingHostAuthentication);

/// A card with derived keys awaiting EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-card-core")]
pub struct CardHandshake<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-card-core")]
crate::opaque_debug!(['a] CardHandshake<'a>, CardHandshake);

/// A host ready to protect its next command.
#[cfg(tc_capability = "scp03-host-core")]
pub struct ActiveHost<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-host-core")]
crate::opaque_debug!(['a] ActiveHost<'a>, ActiveHost);

/// A card ready to verify its next command.
#[cfg(tc_capability = "scp03-card-core")]
pub struct ActiveCard<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-card-core")]
crate::opaque_debug!(['a] ActiveCard<'a>, ActiveCard);

/// A host awaiting a response to a protected command.
#[cfg(tc_capability = "scp03-host-core")]
pub struct PendingHostResponse<'a> {
    storage: Storage<'a>,
    clear_ne: u32,
}

#[cfg(tc_capability = "scp03-host-core")]
crate::opaque_debug!(['a] PendingHostResponse<'a>, PendingHostResponse);

/// A card ready to protect a response.
#[cfg(tc_capability = "scp03-card-core")]
pub struct PendingCardResponse<'a>(Storage<'a>);

#[cfg(tc_capability = "scp03-card-core")]
crate::opaque_debug!(['a] PendingCardResponse<'a>, PendingCardResponse);

/// Protection added to responses for an SCP03 R-MAC session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResponseProtection {
    /// Authenticate the response with a MAC.
    Mac = 0x10,
    /// Authenticate and encrypt the response.
    MacAndEncryption = 0x30,
}

/// The challenge pair exchanged during INITIALIZE UPDATE.
#[derive(Clone, Copy)]
pub struct Challenges<'a> {
    host: &'a [u8],
    card: &'a [u8],
}

crate::opaque_debug!(['a] Challenges<'a>, Challenges);

impl<'a> Challenges<'a> {
    fn native(&self) -> sys::TC_SCP03_challenges {
        sys::TC_SCP03_challenges {
            host: span(self.host),
            card: span(self.card),
        }
    }

    #[cfg(tc_capability = "scp03-s8")]
    /// Pair the eight-byte challenges from one SCP03 exchange.
    pub fn s8(host: &'a [u8; 8], card: &'a [u8; 8]) -> Self {
        Self { host, card }
    }

    #[cfg(tc_capability = "scp03-s16")]
    /// Pair the sixteen-byte challenges from one SCP03 exchange.
    pub fn s16(host: &'a [u8; 16], card: &'a [u8; 16]) -> Self {
        Self { host, card }
    }
}

/// Reusable SCP03 parameters and provisioned static keys.
#[derive(Clone, Copy)]
pub struct Configuration<'a> {
    /// The implementation byte advertised by the card.
    pub implementation: u8,
    /// Static encryption key.
    pub encryption_key: &'a [u8],
    /// Static command authentication key.
    pub mac_key: &'a [u8],
}

crate::opaque_debug!(['a] Configuration<'a>, Configuration);

impl Configuration<'_> {
    fn native(&self) -> sys::TC_SCP03_configuration {
        sys::TC_SCP03_configuration {
            implementation: self.implementation,
            static_encryption: span(self.encryption_key),
            static_mac: span(self.mac_key),
        }
    }
}

/// The native SCP03 session.
pub(crate) enum Scp03 {}

impl crate::scp::Protocol for Scp03 {
    const SIZE: unsafe extern "C" fn(usize) -> usize = sys::TC_SCP03_session_size;
    const ALIGNMENT: unsafe extern "C" fn() -> usize = sys::TC_SCP03_session_alignment;
    const CAPACITY: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_SCP_message_operation,
        u16,
        usize,
        *mut usize,
    ) -> sys::TC_SCP_result = sys::TC_SCP03_message_capacity;
    const ABORT: unsafe extern "C" fn(sys::TC_buffer) = sys::TC_SCP03_session_abort;
    const CLEAR: unsafe extern "C" fn(sys::TC_buffer) = sys::TC_SCP03_session_clear;
}

#[cfg(tc_capability = "scp03-host-core")]
impl crate::scp::HostProtocol for Scp03 {
    const RESPONSE_NE: unsafe extern "C" fn(sys::TC_buffer, u32, *mut u32) -> sys::TC_SCP_result =
        sys::TC_SCP03_session_response_ne;
    const COMMAND_PROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_SCP_command,
        sys::TC_buffer,
        *mut sys::TC_SCP_command,
        *mut usize,
    ) -> sys::TC_SCP_result = sys::TC_SCP03_session_command_protect;
    const RESPONSE_UNPROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_bytes,
        u16,
        sys::TC_buffer,
        *mut usize,
    ) -> sys::TC_SCP_result = sys::TC_SCP03_session_response_unprotect;
}

#[cfg(tc_capability = "scp03-card-core")]
impl crate::scp::CardProtocol for Scp03 {
    const COMMAND_UNPROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_SCP_command,
        sys::TC_buffer,
        *mut sys::TC_SCP_command,
    ) -> sys::TC_SCP_result = sys::TC_SCP03_session_command_unprotect;
    const RESPONSE_PROTECT: unsafe extern "C" fn(
        sys::TC_buffer,
        sys::TC_bytes,
        u16,
        sys::TC_buffer,
        *mut usize,
    ) -> sys::TC_SCP_result = sys::TC_SCP03_session_response_protect;
}

/// Native session size and alignment in bytes, or None for an unavailable width.
pub fn storage_layout(width: KeyWidth) -> Option<core::alloc::Layout> {
    crate::scp::storage_layout::<Scp03>(width)
}

/// Required u64 words, or None if the width or slice alignment is unsupported.
pub fn storage_words(width: KeyWidth) -> Option<usize> {
    crate::scp::storage_words::<Scp03>(width)
}

type Storage<'a> = crate::scp::Storage<'a, Scp03>;

/// Borrow the session storage for keys of the configured width.
fn new_storage<'a>(
    words: &'a mut [u64],
    configuration: &Configuration<'_>,
    challenges: &Challenges<'_>,
) -> Result<Storage<'a>, Error> {
    if configuration.encryption_key.len() != configuration.mac_key.len() {
        return Err(Error::Argument);
    }
    let width =
        KeyWidth::from_bytes(configuration.encryption_key.len()).ok_or(Error::Unsupported)?;
    Storage::borrow(words, width, challenges.host.len(), false)
}

fn begin_rmac(storage: &mut Storage<'_>, protection: ResponseProtection) -> Result<(), Error> {
    // SAFETY: The session exclusively borrows this storage.
    status(unsafe { sys::TC_SCP03_session_begin_rmac(storage.native(), protection as u8) })
}

fn end_rmac(storage: &mut Storage<'_>) -> Result<(), Error> {
    // SAFETY: The session exclusively borrows this storage.
    status(unsafe { sys::TC_SCP03_session_end_rmac(storage.native()) })
}

#[cfg(tc_capability = "scp03-host-core")]
impl Host {
    /// Derive session keys and verify the INITIALIZE UPDATE cryptogram.
    pub fn start<'storage>(
        words: &'storage mut [u64],
        configuration: &Configuration<'_>,
        challenges: Challenges<'_>,
        card_cryptogram: &[u8],
    ) -> Result<HostHandshake<'storage>, Error> {
        let mut storage = new_storage(words, configuration, &challenges)?;
        // SAFETY: The exclusively borrowed storage is disjoint from all inputs.
        status(unsafe {
            sys::TC_SCP03_host_begin(
                storage.native(),
                &configuration.native(),
                challenges.native(),
                span(card_cryptogram),
            )
        })?;
        Ok(HostHandshake(storage))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl Card {
    /// Derive session keys and write the card's INITIALIZE UPDATE cryptogram.
    pub fn start<'storage, 'out>(
        words: &'storage mut [u64],
        configuration: &Configuration<'_>,
        challenges: Challenges<'_>,
        output: &'out mut [u8],
    ) -> Result<(CardHandshake<'storage>, &'out [u8]), Error> {
        let mut storage = new_storage(words, configuration, &challenges)?;
        let mut cryptogram = MaybeUninit::uninit();
        // SAFETY: Storage and output are disjoint exclusive borrows. The native
        // operation initializes the cryptogram descriptor on success.
        status(unsafe {
            sys::TC_SCP03_card_begin(
                storage.native(),
                &configuration.native(),
                challenges.native(),
                buffer(output),
                cryptogram.as_mut_ptr(),
            )
        })?;
        // SAFETY: The successful command writes the descriptor. Its length is checked below.
        let length = unsafe { cryptogram.assume_init() }.length;
        let data = output.get(..length).ok_or(Error::NativeFailure)?;
        Ok((CardHandshake(storage), data))
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> HostHandshake<'a> {
    /// Build the authentication command for the selected encoded class byte.
    /// Send the returned APDU, then pass its response to the pending session.
    /// A short output or a refused class or level returns the handshake.
    pub fn external_authenticate<'out>(
        mut self,
        class: u8,
        security: SecurityLevel,
        output: &'out mut [u8],
    ) -> Result<(PendingHostAuthentication<'a>, Command<'out>), crate::TransitionError<Self>> {
        // The command carries the host cryptogram and the MAC.
        let required = 2 * self.0.mac_bytes;
        self = crate::scp::check_output(self, required, output.len())?;
        let mut command = MaybeUninit::uninit();
        // SAFETY: Native storage, output and the command descriptor are
        // independent exclusive borrows.
        let built = status(unsafe {
            sys::TC_SCP03_host_external_command(
                self.0.native(),
                class,
                security as u8,
                buffer(output),
                command.as_mut_ptr(),
            )
        });
        // A native refusal leaves the session as it was.
        if let Err(error) = built {
            return Err(crate::TransitionError::Rejected { state: self, error });
        }
        // SAFETY: Successful authentication command generation initialized it.
        let command = unsafe { command.assume_init() };
        let apdu = command_from_scp(command, 0, output)?;
        Ok((PendingHostAuthentication(self.0), apdu))
    }
    /// Send EXTERNAL AUTHENTICATE over a bounded APDU channel. A refusal before
    /// anything is sent returns [TransitionError](crate::TransitionError) with
    /// the handshake. A failed authentication or ambiguous transmission clears
    /// the session.
    pub fn activate_over(
        self,
        channel: &mut Channel<'_, impl Transport>,
        class: u8,
        security: SecurityLevel,
    ) -> Result<ActiveHost<'a>, crate::TransitionError<Self>> {
        let mut body = [0; 32];
        let mut answer = [0; 2];
        // The command carries the host cryptogram and the MAC.
        if let Err(error) = channel.admit_proprietary(2 * self.0.mac_bytes, 0, answer.len()) {
            return Err(crate::TransitionError::Rejected { state: self, error });
        }
        let (pending, command) = self.external_authenticate(class, security, &mut body)?;
        let response = channel.exchange_proprietary(&command, &mut answer)?;
        Ok(pending.finish(response)?)
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> PendingHostAuthentication<'a> {
    /// Accept the response to EXTERNAL AUTHENTICATE. Failure clears the session.
    pub fn finish(mut self, response: Response<'_>) -> Result<ActiveHost<'a>, Error> {
        if !response.data().is_empty() {
            return Err(Error::Invalid);
        }
        // SAFETY: The pending session owns its native storage exclusively.
        status(unsafe {
            sys::TC_SCP03_host_external_finish(
                self.0.native(),
                u16::from_be_bytes(response.status().to_bytes()),
            )
        })?;
        Ok(ActiveHost(self.0))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl<'a> CardHandshake<'a> {
    /// Verify the host cryptogram and command MAC, then activate the session.
    /// Failure clears the session.
    pub fn accept_external_authentication(
        mut self,
        command: &Command<'_>,
    ) -> Result<ActiveCard<'a>, crate::TransitionError<Self>> {
        let (command, expected) = scp_command_parts(command);
        if expected != 0 {
            return Err(crate::TransitionError::Rejected {
                state: self,
                error: Error::Invalid,
            });
        }
        // SAFETY: Command data stays readable throughout verification and
        // is disjoint from the exclusively borrowed session.
        status(unsafe { sys::TC_SCP03_card_external_accept(self.0.native(), command) })?;
        Ok(ActiveCard(self.0))
    }
}

#[cfg(tc_capability = "scp03-host-core")]
crate::scp::host_stages!(ActiveHost, PendingHostResponse);

#[cfg(tc_capability = "scp03-host-core")]
impl ActiveHost<'_> {
    /// Apply negotiated response protection at a command boundary.
    /// The application handles the BEGIN R-MAC SESSION exchange.
    pub fn begin_rmac(&mut self, protection: ResponseProtection) -> Result<(), Error> {
        begin_rmac(&mut self.0, protection)
    }

    /// Restore the response protection selected at EXTERNAL AUTHENTICATE.
    /// The application handles the END R-MAC SESSION exchange.
    pub fn end_rmac(&mut self) -> Result<(), Error> {
        end_rmac(&mut self.0)
    }
}

#[cfg(tc_capability = "scp03-card-core")]
crate::scp::card_command_stage!(ActiveCard, PendingCardResponse);
#[cfg(tc_capability = "scp03-card-core")]
crate::scp::card_response_stage!(PendingCardResponse, ActiveCard);

#[cfg(tc_capability = "scp03-card-core")]
impl ActiveCard<'_> {
    /// Apply negotiated response protection at a command boundary.
    /// The application handles the BEGIN R-MAC SESSION exchange.
    pub fn begin_rmac(&mut self, protection: ResponseProtection) -> Result<(), Error> {
        begin_rmac(&mut self.0, protection)
    }

    /// Restore the response protection selected at EXTERNAL AUTHENTICATE.
    /// The application handles the END R-MAC SESSION exchange.
    pub fn end_rmac(&mut self) -> Result<(), Error> {
        end_rmac(&mut self.0)
    }

    /// Wipe the session keys and end the session.
    pub fn abort(self) {
        self.0.abort();
    }
}
