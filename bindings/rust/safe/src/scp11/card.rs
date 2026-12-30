// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    buffer, command_from_scp, handshake_scratch_bytes, scp_command_parts, span, status, sys,
    Command, Curve, Error, HandshakeWorkspace, Identifiers, KeyUsage, KeyWidth, MessagingStorage,
    Mode, NativePolicy, SessionKeys, Variant,
};
use crate::apdu::Response;
use crate::borrowed_span;
use core::{ffi::c_void, mem::MaybeUninit, ptr};

/// The card's keys and the public key authorized by its host certificate policy.
#[derive(Clone)]
pub struct CardCredentials<'a> {
    /// The authorized host's SEC 1 point for mutual authentication. SCP11b uses None.
    pub trusted_host: Option<&'a [u8]>,
    /// Local long-term private scalar.
    pub static_private: &'a [u8],
    /// The card's ephemeral scalar for SCP11a and SCP11b.
    pub ephemeral_private: Option<&'a [u8]>,
    /// The card ephemeral point for SCP11a/b, or its static point for SCP11c.
    pub public_point: &'a [u8],
}

crate::opaque_debug!(['a] CardCredentials<'a>, CardCredentials);

/// A parsed card authentication command. Its original bytes stay borrowed.
pub struct CardHandshake<'a> {
    curve: Curve,
    parameters: sys::TC_SCP11_auth_parameters,
    key_width: KeyWidth,
    host_id: &'a [u8],
    ca_klcc_id: &'a [u8],
    crt: &'a [u8],
    oce_ephemeral_public: &'a [u8],
    command: &'a [u8],
}

crate::opaque_debug!(['a] CardHandshake<'a>, CardHandshake);

// SAFETY: The parameter pointers refer to immutable bytes borrowed for 'a.
unsafe impl Send for CardHandshake<'_> {}

impl<'a> CardHandshake<'a> {
    /// Parse authentication command data with the key version from APDU P1.
    pub fn parse(curve: Curve, key_version: u8, command_data: &'a [u8]) -> Result<Self, Error> {
        let mut command = MaybeUninit::uninit();
        // SAFETY: Only the native output descriptor is writable.
        let parsed = unsafe {
            status(sys::TC_SCP11_auth_command_parse(
                curve as sys::TC_EC_curve,
                key_version,
                span(command_data),
                command.as_mut_ptr(),
            ))?;
            command.assume_init()
        };
        let mut parameters = parsed.parameters;
        let key_width =
            KeyWidth::from_bytes(parameters.key_length.into()).ok_or(Error::NativeFailure)?;
        // An absent identifier is a null span.
        let field = |native: sys::TC_bytes| match native.length {
            0 => Ok(&[][..]),
            _ => borrowed_span(command_data, native),
        };
        let host_id = field(parameters.host_id)?;
        let ca_klcc_id = field(parameters.ca_klcc_id)?;
        let crt = field(parsed.crt)?;
        let oce_ephemeral_public = field(parsed.oce_ephemeral_public)?;
        // The native reply operation reads identifiers from the original command.
        parameters.host_id = span(&[]);
        parameters.ca_klcc_id = span(&[]);
        Ok(Self {
            curve,
            parameters,
            key_width,
            host_id,
            ca_klcc_id,
            crt,
            oce_ephemeral_public,
            command: command_data,
        })
    }

    /// The SCP11 variant selected by the command.
    pub fn variant(&self) -> Result<Variant, Error> {
        match self.parameters.variant {
            sys::TC_SCP11_variant_TC_SCP11_A => Ok(Variant::A),
            sys::TC_SCP11_variant_TC_SCP11_B => Ok(Variant::B),
            sys::TC_SCP11_variant_TC_SCP11_C => Ok(Variant::C),
            _ => Err(Error::NativeFailure),
        }
    }

    /// The protection the host requested.
    pub fn key_usage(&self) -> Result<KeyUsage, Error> {
        [
            KeyUsage::CommandAndResponseMac,
            KeyUsage::CommandAndResponseEncryption,
            KeyUsage::CommandEncryption,
            KeyUsage::CommandEncryptionAndResponseMac,
        ]
        .into_iter()
        .find(|usage| *usage as u8 == self.parameters.key_usage)
        .ok_or(Error::NativeFailure)
    }

    /// The host identifier, empty when the command carries none. The card
    /// policy checks it against the authorized host.
    pub const fn host_id(&self) -> &'a [u8] {
        self.host_id
    }

    /// The CA-KLCC identifier, empty when the command carries none.
    pub const fn ca_klcc_id(&self) -> &'a [u8] {
        self.ca_klcc_id
    }

    /// The encoded control reference template, which the receipt covers.
    pub const fn control_reference_template(&self) -> &'a [u8] {
        self.crt
    }

    /// The host's ephemeral public point.
    pub const fn oce_ephemeral_public(&self) -> &'a [u8] {
        self.oce_ephemeral_public
    }

    /// Return the negotiated AES key width for this session.
    pub const fn key_width(&self) -> KeyWidth {
        self.key_width
    }

    /// Exact byte length for [HandshakeWorkspace::scratch] when replying to this command.
    pub fn scratch_bytes(&self, identifiers: Identifiers<'_>) -> Result<usize, Error> {
        handshake_scratch_bytes(
            self.curve,
            self.parameters.variant,
            self.host_id.len(),
            identifiers,
        )
    }

    /// Generate the authentication reply and provisional keys.
    /// Use [Self::scratch_bytes] to size the handshake scratch for these identifiers.
    pub fn reply<'keys, 'reply>(
        self,
        credentials: CardCredentials<'_>,
        identifiers: Identifiers<'_>,
        key_storage: &'keys mut [u8],
        workspace: &mut HandshakeWorkspace<'_>,
        output: &'reply mut [u8],
    ) -> Result<CardReply<'keys, 'reply>, Error> {
        let mut keys = SessionKeys::new(self.key_width, key_storage)?;
        let mut reply = sys::TC_SCP11_card_response {
            output: buffer(output),
            encoded: span(&[]),
            receipt: span(&[]),
        };
        let (sin_or_group, sdin) = identifiers.parts(self.parameters.variant)?;
        let configuration = sys::TC_SCP11_configuration {
            curve: self.curve as sys::TC_EC_curve,
            key_version: self.parameters.key_version,
            sin_or_group: span(sin_or_group),
            sdin: span(sdin),
        };
        let request = sys::TC_SCP11_card_reply_request {
            command: span(self.command),
            peer_static_public: span(credentials.trusted_host.unwrap_or_default()),
            local_static_private: span(credentials.static_private),
            local_ephemeral_private: span(credentials.ephemeral_private.unwrap_or_default()),
            local_public: span(credentials.public_point),
        };
        // SAFETY: The keys, workspace, budget, scratch and output are disjoint
        // mutable borrows. The input slices stay readable through the call.
        status(unsafe {
            sys::TC_SCP11_card_reply(
                &configuration,
                &request,
                &mut keys.native(),
                workspace.ec.native_ptr(),
                &mut *workspace.budget.steps(),
                buffer(workspace.scratch),
                &mut reply,
            )
        })?;
        let data = borrowed_span(output, reply.encoded)?;
        let receipt = borrowed_span(data, reply.receipt)?;
        Ok(CardReply {
            parameters: self.parameters,
            keys,
            data,
            receipt,
        })
    }
}

/// The encoded authentication reply and provisional card key material.
pub struct CardReply<'keys, 'reply> {
    parameters: sys::TC_SCP11_auth_parameters,
    keys: SessionKeys<'keys>,
    data: &'reply [u8],
    receipt: &'reply [u8],
}

crate::opaque_debug!(['keys, 'reply] CardReply<'keys, 'reply>, CardReply);

impl<'reply> CardReply<'_, 'reply> {
    /// S-DEK for sensitive data such as PUT KEY. Copy it before activation,
    /// which wipes the handshake keys.
    pub fn data_encryption_key(&self) -> &[u8] {
        self.keys.data_encryption_key()
    }

    /// The receipt carried in the response data.
    pub const fn receipt(&self) -> &'reply [u8] {
        self.receipt
    }

    /// Response body to send with status 9000.
    pub fn response_data(&self) -> &[u8] {
        self.data
    }

    /// Prepare to verify the first protected command. SCP11c requires a policy.
    pub fn activate<'storage>(
        self,
        words: &'storage mut [u64],
        mode: Mode,
        policy: Option<&'storage mut CardPolicy<'_>>,
    ) -> Result<ProvisionalCard<'storage>, Error> {
        activate_card(
            self.keys,
            words,
            mode,
            &self.parameters,
            self.receipt,
            policy,
        )
    }
}

impl SessionKeys<'_> {
    /// Prepare card secure messaging with keys from [super::KeyAgreement::derive].
    ///
    /// The caller sends `receipt` to the host in its authentication response.
    /// It seeds the command MAC chain. SCP11c requires a policy. The keys are
    /// wiped on return.
    pub fn activate_card<'storage>(
        self,
        words: &'storage mut [u64],
        mode: Mode,
        variant: Variant,
        usage: KeyUsage,
        receipt: &[u8; 16],
        policy: Option<&'storage mut CardPolicy<'_>>,
    ) -> Result<ProvisionalCard<'storage>, Error> {
        let width = KeyWidth::from_bytes(self.encryption_key().len()).ok_or(Error::Unsupported)?;
        let parameters = sys::TC_SCP11_auth_parameters {
            variant: variant as sys::TC_SCP11_variant,
            key_usage: usage as u8,
            key_length: width as u8,
            key_version: 0,
            host_id: span(&[]),
            ca_klcc_id: span(&[]),
        };
        activate_card(self, words, mode, &parameters, receipt, policy)
    }
}

fn activate_card<'storage>(
    keys: SessionKeys<'_>,
    words: &'storage mut [u64],
    mode: Mode,
    parameters: &sys::TC_SCP11_auth_parameters,
    receipt: &[u8],
    policy: Option<&'storage mut CardPolicy<'_>>,
) -> Result<ProvisionalCard<'storage>, Error> {
    let native_policy = if policy.is_some() {
        NativePolicy {
            callback: Some(defer_authorization),
            context: ptr::null_mut(),
        }
    } else {
        NativePolicy::NONE
    };
    let storage = keys.activate(
        words,
        mode,
        sys::TC_SCP_role_TC_SCP_ROLE_CARD,
        parameters,
        receipt,
        native_policy,
    )?;
    Ok(ProvisionalCard(CardState {
        storage,
        policy: policy.map(|policy| CardPolicy(&mut *policy.0)),
        mac_bytes: mode as usize,
    }))
}

/// Authenticated command fields supplied to the card authorization policy.
#[derive(Clone)]
pub struct CardCommand<'a> {
    /// Command class byte (CLA).
    pub class: u8,
    /// Command instruction byte (INS).
    pub instruction: u8,
    /// First and second command parameter bytes P1 and P2.
    pub parameters: [u8; 2],
    /// Command data passed to the card policy.
    pub data: &'a [u8],
}

crate::opaque_debug!(['a] CardCommand<'a>, CardCommand);

/// Command authorization invoked in Rust after the native core verifies and
/// decrypts a command. Returning false or unwinding clears the session and
/// the command plaintext.
pub struct CardPolicy<'a>(&'a mut (dyn FnMut(CardCommand<'_>) -> bool + Send));

crate::opaque_debug!(['a] CardPolicy<'a>, CardPolicy);

impl<'a> CardPolicy<'a> {
    /// Borrow a callback that decides whether the card permits the supplied command.
    pub fn new(authorize: &'a mut (dyn FnMut(CardCommand<'_>) -> bool + Send)) -> Self {
        Self(authorize)
    }
}

// The native core requires a policy acknowledgment for SCP11c. Application
// authorization runs in Rust before the authenticated command leaves this binding.
unsafe extern "C" fn defer_authorization(
    _: *mut c_void,
    _: *const sys::TC_SCP_command,
) -> sys::TC_SCP_result {
    sys::TC_result_TC_RESULT_OK
}

struct CommandOutput<'a> {
    bytes: &'a mut [u8],
    wipe: bool,
}

impl Drop for CommandOutput<'_> {
    fn drop(&mut self) {
        if self.wipe {
            // SAFETY: This guard exclusively borrows exactly what the native call wrote.
            unsafe { sys::TC_secure_zero(self.bytes.as_mut_ptr().cast(), self.bytes.len()) };
        }
    }
}

struct CardState<'a> {
    storage: MessagingStorage<'a>,
    policy: Option<CardPolicy<'a>>,
    mac_bytes: usize,
}

impl<'a> CardState<'a> {
    fn unprotect<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
        offline: bool,
    ) -> Result<(Self, Command<'out>), Error> {
        if self.storage.offline != offline {
            return Err(Error::Invalid);
        }
        let (command, expected) = scp_command_parts(command);
        let protected_length = command.data.length;
        let mut clear = MaybeUninit::uninit();
        // SAFETY: The session, command and output are disjoint. The native
        // acknowledgment is stateless and calls no application code.
        status(unsafe {
            sys::TC_SCP11_session_command_unprotect(
                self.storage.native(),
                command,
                buffer(output),
                clear.as_mut_ptr(),
            )
        })?;
        // SAFETY: Success initialized the clear command descriptor.
        let clear = unsafe { clear.assume_init() };
        if let Some(policy) = &mut self.policy {
            // All SCP11 command modes authenticate with a MAC. The native core
            // writes the rest of the payload, including any encryption padding.
            let written = protected_length
                .checked_sub(self.mac_bytes)
                .ok_or(Error::NativeFailure)?;
            let bytes = output.get_mut(..written).ok_or(Error::NativeFailure)?;
            let mut plaintext = CommandOutput { bytes, wipe: true };
            let data = plaintext
                .bytes
                .get(..clear.data.length)
                .ok_or(Error::NativeFailure)?;
            let approved = (policy.0)(CardCommand {
                class: clear.cla,
                instruction: clear.ins,
                parameters: [clear.p1, clear.p2],
                data,
            });
            if !approved {
                return Err(Error::Invalid);
            }
            plaintext.wipe = false;
        }
        let command = command_from_scp(clear, expected, output)?;
        Ok((self, command))
    }
}

/// A card awaiting the first protected command as proof of host key possession.
pub struct ProvisionalCard<'a>(CardState<'a>);

crate::opaque_debug!(['a] ProvisionalCard<'a>, ProvisionalCard);

impl<'a> ProvisionalCard<'a> {
    /// Return the bytes needed to authenticate and decrypt this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            0,
            command.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Verify and decrypt the first command before allowing a response.
    pub fn unprotect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingCardResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        if self.0.storage.offline {
            return Err(crate::TransitionError::Rejected {
                state: self,
                error: Error::Invalid,
            });
        }
        let (ready, required) =
            crate::scp::preflight(self, |card| card.unprotect_command_capacity(command))?;
        self = crate::scp::check_output(ready, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, false)?;
        Ok((PendingCardResponse(state), command))
    }

    /// Verify and decrypt a command in an SCP11c command-only session.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_offline_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Command<'out>), crate::TransitionError<Self>> {
        if !self.0.storage.offline {
            return Err(crate::TransitionError::Rejected {
                state: self,
                error: Error::Invalid,
            });
        }
        let (ready, required) =
            crate::scp::preflight(self, |card| card.unprotect_command_capacity(command))?;
        self = crate::scp::check_output(ready, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, true)?;
        Ok((ActiveCard(state), command))
    }
}

/// A card ready to authenticate another command.
pub struct ActiveCard<'a>(CardState<'a>);

crate::opaque_debug!(['a] ActiveCard<'a>, ActiveCard);

impl<'a> ActiveCard<'a> {
    /// Return the bytes needed to authenticate and decrypt this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            0,
            command.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Wipe the session keys and end the session.
    pub fn abort(mut self) {
        // SAFETY: The session exclusively borrows this storage.
        unsafe { sys::TC_SCP11_session_abort(self.0.storage.native()) };
    }

    /// Verify and decrypt one command. A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingCardResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        if self.0.storage.offline {
            return Err(crate::TransitionError::Rejected {
                state: self,
                error: Error::Invalid,
            });
        }
        let (ready, required) =
            crate::scp::preflight(self, |card| card.unprotect_command_capacity(command))?;
        self = crate::scp::check_output(ready, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, false)?;
        Ok((PendingCardResponse(state), command))
    }

    /// Verify and decrypt a command in an SCP11c command-only session.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_offline_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Command<'out>), crate::TransitionError<Self>> {
        if !self.0.storage.offline {
            return Err(crate::TransitionError::Rejected {
                state: self,
                error: Error::Invalid,
            });
        }
        let (ready, required) =
            crate::scp::preflight(self, |card| card.unprotect_command_capacity(command))?;
        self = crate::scp::check_output(ready, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, true)?;
        Ok((ActiveCard(state), command))
    }
}

/// A card that authenticated a command and owes a response.
pub struct PendingCardResponse<'a>(CardState<'a>);

crate::opaque_debug!(['a] PendingCardResponse<'a>, PendingCardResponse);

impl<'a> PendingCardResponse<'a> {
    /// Return the bytes needed to protect this response.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn protect_response_capacity(&self, response: Response<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_RESPONSE_PROTECT,
            u16::from_be_bytes(response.status().to_bytes()),
            response.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Protect the response data and retain its status word for transport.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn protect_response<'out>(
        mut self,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Response<'out>), crate::TransitionError<Self>> {
        let (ready, required) =
            crate::scp::preflight(self, |card| card.protect_response_capacity(response))?;
        self = crate::scp::check_output(ready, required, output.len())?;
        let mut written = 0;
        // SAFETY: The response data, output and session are disjoint.
        status(unsafe {
            sys::TC_SCP11_session_response_protect(
                self.0.storage.native(),
                span(response.data()),
                u16::from_be_bytes(response.status().to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let protected = output.get(..written).ok_or(Error::NativeFailure)?;
        Ok((
            ActiveCard(self.0),
            Response::from_parts(protected, response.status()),
        ))
    }
}
