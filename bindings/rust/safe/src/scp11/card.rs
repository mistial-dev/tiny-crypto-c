// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    buffer, command_from_scp, handshake_scratch_bytes, scp_command_parts, span, status, sys,
    Command, Curve, Error, HandshakeWorkspace, Identifiers, KeyUsage, KeyWidth, MessagingStorage,
    Mode, NativePolicy, SessionKeys, Variant,
};
use crate::borrowed_span;
use crate::scp::{CardStore, Storage};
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
    /// The handshake keys are cleared on success. A refusal, such as `words`
    /// too short for the key width or a missing SCP11c policy, returns
    /// [TransitionError::Rejected](crate::TransitionError) with this reply and
    /// its keys.
    // The refusal returns the reply by value. The crate has no heap to box it.
    #[allow(clippy::result_large_err)]
    pub fn activate<'storage>(
        mut self,
        words: &'storage mut [u64],
        mode: Mode,
        policy: Option<&'storage mut CardPolicy<'_>>,
    ) -> Result<ProvisionalCard<'storage>, crate::TransitionError<Self>> {
        match activate_card(
            &mut self.keys,
            words,
            mode,
            &self.parameters,
            self.receipt,
            policy,
        ) {
            Ok(card) => Ok(card),
            Err(error) => Err(crate::TransitionError::Rejected { state: self, error }),
        }
    }
}

impl SessionKeys<'_> {
    /// Prepare card secure messaging with keys from [super::KeyAgreement::derive].
    ///
    /// The caller sends `receipt` to the host in its authentication response.
    /// It seeds the command MAC chain. SCP11c requires a policy. The keys are
    /// wiped on success. A refusal returns them in
    /// [TransitionError::Rejected](crate::TransitionError).
    pub fn activate_card<'storage>(
        mut self,
        words: &'storage mut [u64],
        mode: Mode,
        variant: Variant,
        usage: KeyUsage,
        receipt: &[u8; 16],
        policy: Option<&'storage mut CardPolicy<'_>>,
    ) -> Result<ProvisionalCard<'storage>, crate::TransitionError<Self>> {
        let Some(width) = KeyWidth::from_bytes(self.encryption_key().len()) else {
            let error = Error::Unsupported;
            return Err(crate::TransitionError::Rejected { state: self, error });
        };
        let parameters = sys::TC_SCP11_auth_parameters {
            variant: variant as sys::TC_SCP11_variant,
            key_usage: usage as u8,
            key_length: width as u8,
            key_version: 0,
            host_id: span(&[]),
            ca_klcc_id: span(&[]),
        };
        match activate_card(&mut self, words, mode, &parameters, receipt, policy) {
            Ok(card) => Ok(card),
            Err(error) => Err(crate::TransitionError::Rejected { state: self, error }),
        }
    }
}

fn activate_card<'storage>(
    keys: &mut SessionKeys<'_>,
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
    let storage = keys.messaging(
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
}

impl<'a> CardStore<'a> for CardState<'a> {
    type Protocol = super::Scp11;

    fn storage(&self) -> &Storage<'a, super::Scp11> {
        &self.storage
    }

    fn storage_mut(&mut self) -> &mut Storage<'a, super::Scp11> {
        &mut self.storage
    }

    fn open<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Command<'out>), Error> {
        let (command, expected) = scp_command_parts(command);
        let protected_length = command.data.length;
        // The native acknowledgment is stateless and calls no application code.
        let clear = self.storage.open_command(command, output)?;
        if let Some(policy) = &mut self.policy {
            // All SCP11 command modes authenticate with a MAC. The native core
            // writes the rest of the payload, including any encryption padding.
            let written = protected_length
                .checked_sub(self.storage.mac_bytes)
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

/// A card ready to authenticate another command.
pub struct ActiveCard<'a>(CardState<'a>);

crate::opaque_debug!(['a] ActiveCard<'a>, ActiveCard);

/// A card that authenticated a command and owes a response.
pub struct PendingCardResponse<'a>(CardState<'a>);

crate::opaque_debug!(['a] PendingCardResponse<'a>, PendingCardResponse);

crate::scp::card_command_stage!(ProvisionalCard, PendingCardResponse);
crate::scp::card_command_stage!(ActiveCard, PendingCardResponse);
crate::scp::card_response_stage!(PendingCardResponse, ActiveCard);

/// The command-only operation of one card stage.
macro_rules! offline_command_stage {
    ($stage:ident) => {
        impl<'a> $stage<'a> {
            /// Verify and decrypt a command in an SCP11c command-only session.
            /// A short output returns the current stage. Other errors clear the session.
            pub fn unprotect_offline_command<'out>(
                self,
                command: &Command<'_>,
                output: &'out mut [u8],
            ) -> Result<(ActiveCard<'a>, Command<'out>), crate::TransitionError<Self>> {
                let (state, command) = crate::scp::open_command(
                    self,
                    |stage| &stage.0,
                    |stage| stage.0,
                    true,
                    command,
                    output,
                )?;
                Ok((ActiveCard(state), command))
            }
        }
    };
}

offline_command_stage!(ProvisionalCard);
offline_command_stage!(ActiveCard);

impl ActiveCard<'_> {
    /// Wipe the session keys and end the session.
    pub fn abort(self) {
        self.0.storage.abort();
    }
}
