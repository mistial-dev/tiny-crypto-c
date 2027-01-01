// SPDX-License-Identifier: GPL-2.0-or-later
//! GlobalPlatform SCP01 and SCP02 for short APDUs.
//!
//! The native session manages keys, chaining and authentication. Commands and
//! responses use the APDU types. A host either exchanges them over a
//! [Channel] or transports the protected bytes itself.
#[cfg(tc_scp_tdea_card)]
use crate::apdu::command_from_scp;
#[cfg(all(tc_capability = "scp02-card", not(tc_scp_tdea_host)))]
use crate::apdu::Response;
#[cfg(tc_scp_tdea_host)]
use crate::apdu::{Channel, Response, SecureExchangeScratch, Transport};
#[cfg(tc_scp_tdea_host)]
use crate::TransitionError;
use crate::{
    apdu::{scp_command_parts, Command},
    buffer, span, status, Error,
};
use tiny_crypto_c_sys as sys;

pub use crate::scp_level::SecurityLevel;

/// Scratch for standalone derivation and cryptograms. Each native operation
/// wipes the scratch it used before returning. Reuse it across both protocols.
pub struct Workspace(sys::TC_SCP_TDEA_workspace);

crate::opaque_debug!([] Workspace, Workspace);

impl Workspace {
    /// Initialize clear TDEA storage for the selected session.
    pub const fn new() -> Self {
        // SAFETY: The workspace consists of integer and byte arrays.
        Self(unsafe { core::mem::zeroed() })
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! key_storage {
    ($keys:ident, $clear:ident, $implementation_check:ident) => {
        /// Check the provisioned implementation option before starting a handshake.
        pub fn check_implementation(option: u8) -> Result<(), Error> {
            // SAFETY: The native checker accepts any option byte by value.
            status(unsafe { sys::$implementation_check(option) })
        }

        /// Caller-owned session keys. Derivation writes directly into this
        /// storage. Dropping or clearing the storage wipes every key.
        pub struct KeyStorage(sys::$keys);

        crate::opaque_debug!([] KeyStorage, KeyStorage);

        impl KeyStorage {
            /// Initialize clear TDEA storage for the selected session.
            pub const fn new() -> Self {
                // SAFETY: Native key storage contains only fixed-size byte arrays.
                Self(unsafe { core::mem::zeroed() })
            }

            /// Erase derived keys once the last borrowed view is no longer used.
            pub fn clear(&mut self) {
                // SAFETY: The owner lends its entire key storage exclusively for clearing.
                unsafe { sys::$clear(&mut self.0) }
            }
        }

        impl Default for KeyStorage {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Drop for KeyStorage {
            fn drop(&mut self) {
                self.clear();
            }
        }
    };
}

// Both native calls take the same challenge fields in the same argument order.
// Keep generation and peer verification together under the same role selector.
macro_rules! cryptograms {
    ($generate:ident => $write:ident, $verify:ident => $check:ident, $($field:ident),+) => {
        /// Generate this role's authentication cryptogram with the session encryption key.
        pub fn $generate(
            self,
            workspace: &mut Workspace,
            encryption: &[u8; 16],
        ) -> Result<[u8; 8], Error> {
            let mut proof = [0; 8];
            // SAFETY: The fixed-size output and scratch cannot overlap the borrowed challenges.
            status(unsafe {
                sys::$write(
                    &mut workspace.0,
                    span(encryption),
                    $(span(self.$field),)+
                    buffer(&mut proof),
                )
            })?;
            Ok(proof)
        }

        /// Check the peer's cryptogram in constant time. A mismatch returns [`Error::Invalid`].
        /// Verify the EXTERNAL AUTHENTICATE command MAC separately.
        pub fn $verify(
            self,
            workspace: &mut Workspace,
            encryption: &[u8; 16],
            received: &[u8; 8],
        ) -> Result<(), Error> {
            // SAFETY: The workspace is exclusive and every input spans a fixed-size array.
            status(unsafe {
                sys::$check(
                    &mut workspace.0,
                    span(encryption),
                    $(span(self.$field),)+
                    span(received),
                )
            })
        }
    };
}

/// Deprecated: SCP01 is deprecated (GlobalPlatform Card Specification v2.3.1 Appendix D).
#[cfg(tc_scp01)]
pub mod scp01;
/// Deprecated: SCP02 is deprecated (GlobalPlatform Card Specification v2.3.1 Appendix E).
#[cfg(tc_scp02)]
pub mod scp02;

/// Implementation option and static two-key TDEA keys.
#[derive(Clone)]
pub struct Keys<'a> {
    /// The security domain's implementation option.
    pub implementation: u8,
    /// The 16-byte static encryption key.
    pub encryption: &'a [u8; 16],
    /// The 16-byte static MAC key.
    pub mac: &'a [u8; 16],
}

crate::opaque_debug!(['a] Keys<'a>, Keys);

/// Static keys and exchange values for an explicit session.
#[non_exhaustive]
pub enum Explicit<'a> {
    /// SCP01 with eight-byte host and card challenges.
    #[cfg(tc_scp01)]
    Scp01 {
        /// Provisioned keys and implementation.
        keys: Keys<'a>,
        /// The host's challenge.
        host: &'a [u8; 8],
        /// The card's challenge.
        card: &'a [u8; 8],
    },
    /// SCP02 with an eight-byte host challenge and six-byte card challenge.
    #[cfg(tc_scp02)]
    Scp02 {
        /// Provisioned keys and implementation.
        keys: Keys<'a>,
        /// Static data encryption key.
        data_encryption: &'a [u8; 16],
        /// The host's challenge.
        host: &'a [u8; 8],
        /// The card's challenge.
        card: &'a [u8; 6],
        /// The card's sequence counter in wire order.
        sequence_counter: &'a [u8; 2],
    },
}

crate::opaque_debug!(['a] Explicit<'a>, Explicit);

#[cfg(tc_scp02)]
/// Static keys and exchange values for an implicit SCP02 session.
#[derive(Clone)]
pub struct Implicit<'a> {
    /// Provisioned keys and an implicit-mode implementation.
    pub keys: Keys<'a>,
    /// Static data encryption key.
    pub data_encryption: &'a [u8; 16],
    /// The card's sequence counter in wire order.
    pub sequence_counter: &'a [u8; 2],
    /// Selected application's AID.
    pub application_aid: &'a [u8],
}

#[cfg(tc_scp02)]
crate::opaque_debug!(['a] Implicit<'a>, Implicit);

enum Native {
    Empty,
    #[cfg(tc_scp01)]
    Scp01(sys::TC_SCP01_session),
    #[cfg(tc_scp02)]
    Scp02(sys::TC_SCP02_session),
}

/// Caller-owned storage for one SCP01 or SCP02 session.
/// Pending and active stages borrow the storage exclusively and wipe it on drop.
pub struct SessionStorage {
    session: Native,
    scratch: Workspace,
}

crate::opaque_debug!([] SessionStorage, SessionStorage);

// SAFETY: The only pointer in the native session refers to the workspace in this
// same value, and every use writes it again before the call.
unsafe impl Send for SessionStorage {}

impl SessionStorage {
    /// Creates empty, zeroed storage.
    pub const fn new() -> Self {
        Self {
            session: Native::Empty,
            scratch: Workspace::new(),
        }
    }

    /// Derives the six-byte card challenge for an SCP02 implementation that
    /// uses pseudorandom challenges. Supply its command MAC key and the
    /// selected security domain's 5–16 byte AID.
    #[cfg(tc_capability = "scp02-card")]
    pub fn derive_scp02_card_challenge(
        &mut self,
        command_mac_key: &[u8; 16],
        application_aid: &[u8],
    ) -> Result<[u8; 6], Error> {
        let mut challenge = [0; 6];
        // SAFETY: The six-byte challenge output is separate from scratch and key material.
        status(unsafe {
            sys::TC_SCP02_pseudorandom_challenge(
                &mut self.scratch.0,
                span(command_mac_key),
                span(application_aid),
                buffer(&mut challenge),
            )
        })?;
        Ok(challenge)
    }

    /// Erase the session and scratch. Dropping a session stage does this automatically.
    pub fn clear(&mut self) {
        // SAFETY: A forgotten guard can let storage move. Replace the native scratch
        // pointer before cleanup so C only accesses the current, exclusive borrow.
        unsafe {
            match &mut self.session {
                Native::Empty => sys::TC_secure_zero(
                    (&mut self.scratch.0 as *mut sys::TC_SCP_TDEA_workspace).cast(),
                    core::mem::size_of::<sys::TC_SCP_TDEA_workspace>(),
                ),
                #[cfg(tc_scp01)]
                Native::Scp01(raw) => {
                    raw.workspace = &mut self.scratch.0;
                    sys::TC_SCP01_session_clear(raw);
                }
                #[cfg(tc_scp02)]
                Native::Scp02(raw) => {
                    raw.workspace = &mut self.scratch.0;
                    sys::TC_SCP02_session_clear(raw);
                }
            }
        }
        self.session = Native::Empty;
    }
}

impl Default for SessionStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SessionStorage {
    fn drop(&mut self) {
        self.clear();
    }
}

// Both native sessions name their state, keys and scratch pointer alike, so one
// body reads either.
macro_rules! each_session {
    ($native:expr, $raw:ident => $body:expr, empty => $empty:expr) => {
        match $native {
            #[cfg(tc_scp01)]
            Native::Scp01($raw) => $body,
            #[cfg(tc_scp02)]
            Native::Scp02($raw) => $body,
            Native::Empty => $empty,
        }
    };
}

// Native sessions retain a pointer to scratch. This borrow pins both fields
// for every native call, even when the Rust stage itself moves.
struct State<'a> {
    storage: &'a mut SessionStorage,
}

impl<'a> State<'a> {
    /// The native session with its scratch pointer set from the current
    /// borrow. C stores that pointer, and Rust may move the storage between
    /// calls.
    fn session(&mut self) -> &mut Native {
        let SessionStorage { session, scratch } = &mut *self.storage;
        each_session!(&mut *session, raw => raw.workspace = &mut scratch.0, empty => {});
        session
    }

    /// The SCP02 session data encryption key. SCP01 has none.
    #[cfg(any(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
    fn scp02_data_encryption_key(&self) -> Option<&[u8; 16]> {
        match &self.storage.session {
            Native::Scp02(raw) => Some(&raw.keys.data_encryption),
            _ => None,
        }
    }

    /// Whether the handshake still waits to build EXTERNAL AUTHENTICATE.
    #[cfg(tc_scp_tdea_host)]
    fn awaits_authentication(&mut self) -> bool {
        let state = each_session!(self.session(), raw => Some(raw.state), empty => None);
        state == Some(sys::TC_SCP_session_state_TC_SCP_SESSION_PEER_AUTHENTICATED as _)
    }

    fn abort(mut self) {
        // SAFETY: The stage still exclusively borrows both the session and its scratch.
        unsafe {
            match self.session() {
                #[cfg(tc_scp01)]
                Native::Scp01(raw) => sys::TC_SCP01_session_abort(raw),
                #[cfg(tc_scp02)]
                Native::Scp02(raw) => sys::TC_SCP02_session_abort(raw),
                Native::Empty => {}
            }
        }
    }

    fn explicit(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
        role: sys::TC_SCP_role,
    ) -> Result<Self, Error> {
        storage.clear();
        let mut state = Self { storage };
        match input {
            #[cfg(tc_scp01)]
            Explicit::Scp01 { keys, host, card } => {
                state.init_scp01(keys, host, card, role)?;
            }
            #[cfg(tc_scp02)]
            Explicit::Scp02 {
                keys,
                data_encryption,
                host,
                card,
                sequence_counter,
            } => {
                let request = sys::TC_SCP02_session_request {
                    role,
                    implementation: keys.implementation,
                    static_encryption: span(keys.encryption),
                    static_mac: span(keys.mac),
                    static_data_encryption: span(data_encryption),
                    host_challenge: span(host),
                    card_challenge: span(card),
                    sequence_counter: span(sequence_counter),
                    application_aid: span(&[]),
                };
                state.init_scp02(&request)?;
            }
        }
        Ok(state)
    }

    #[cfg(tc_scp01)]
    fn init_scp01(
        &mut self,
        keys: Keys<'_>,
        host: &[u8; 8],
        card: &[u8; 8],
        role: sys::TC_SCP_role,
    ) -> Result<(), Error> {
        // SAFETY: The native session permits zeroed integers, byte arrays and null scratch.
        self.storage.session = Native::Scp01(unsafe { core::mem::zeroed() });
        let Native::Scp01(session) = &mut self.storage.session else {
            unreachable!()
        };
        let request = sys::TC_SCP01_session_request {
            role,
            implementation: keys.implementation,
            static_encryption: span(keys.encryption),
            static_mac: span(keys.mac),
            host_challenge: span(host),
            card_challenge: span(card),
        };
        // SAFETY: State keeps scratch stationary while C retains its pointer.
        status(unsafe {
            sys::TC_SCP01_session_init(session, &request, &mut self.storage.scratch.0)
        })
    }

    #[cfg(tc_scp02)]
    fn init_scp02(&mut self, request: &sys::TC_SCP02_session_request) -> Result<(), Error> {
        // SAFETY: The unkeyed session permits zeroed fields and a null scratch pointer.
        self.storage.session = Native::Scp02(unsafe { core::mem::zeroed() });
        let Native::Scp02(session) = &mut self.storage.session else {
            unreachable!()
        };
        // SAFETY: The request is consumed inline and State pins the retained scratch.
        status(unsafe { sys::TC_SCP02_session_init(session, request, &mut self.storage.scratch.0) })
    }

    #[cfg(tc_scp02)]
    fn implicit(
        storage: &'a mut SessionStorage,
        input: Implicit<'_>,
        role: sys::TC_SCP_role,
    ) -> Result<Self, Error> {
        storage.clear();
        let mut state = Self { storage };
        let request = sys::TC_SCP02_session_request {
            role,
            implementation: input.keys.implementation,
            static_encryption: span(input.keys.encryption),
            static_mac: span(input.keys.mac),
            static_data_encryption: span(input.data_encryption),
            host_challenge: span(&[]),
            card_challenge: span(&[]),
            sequence_counter: span(input.sequence_counter),
            application_aid: span(input.application_aid),
        };
        state.init_scp02(&request)?;
        Ok(state)
    }
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        self.storage.clear();
    }
}

// Bind each operation only for the native protocol and role that implements it.
macro_rules! dispatch {
    ($state:expr, $one:literal => $f1:ident, $two:literal => $f2:ident $(, $arg:expr)+) => {
        match $state.session() {
            #[cfg(tc_scp01)]
            Native::Scp01(raw) => {
                #[cfg(tc_capability = $one)]
                // SAFETY: The matched SCP01 stage owns the session and its backing scratch.
                { status(unsafe { sys::$f1(raw $(, $arg)+) }) }
                #[cfg(not(tc_capability = $one))]
                { let _ = raw; Err(Error::Unsupported) }
            }
            #[cfg(tc_scp02)]
            Native::Scp02(raw) => {
                #[cfg(tc_capability = $two)]
                // SAFETY: The matched SCP02 stage owns the session and its backing scratch.
                { status(unsafe { sys::$f2(raw $(, $arg)+) }) }
                #[cfg(not(tc_capability = $two))]
                { let _ = raw; Err(Error::Unsupported) }
            }
            Native::Empty => Err(Error::Invalid),
        }
    }
}

#[cfg(tc_scp_tdea_host)]
/// A host that has authenticated the card cryptogram.
pub struct HostAuthentication<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
crate::opaque_debug!(['a] HostAuthentication<'a>, HostAuthentication);

#[cfg(tc_scp_tdea_host)]
/// The EXTERNAL AUTHENTICATE command, including its 16-byte authenticated data field.
pub struct ExternalAuthenticate {
    header: [u8; 4],
    data: [u8; 16],
}

#[cfg(tc_scp_tdea_host)]
crate::opaque_debug!([] ExternalAuthenticate, ExternalAuthenticate);

#[cfg(tc_scp_tdea_host)]
impl ExternalAuthenticate {
    /// Views the command for transport to the card.
    pub fn command(&self) -> Command<'_> {
        let [class, instruction, p1, p2] = self.header;
        Command::new(class, instruction, [p1, p2]).with_data(&self.data)
    }
}

#[cfg(tc_scp_tdea_host)]
impl<'a> HostAuthentication<'a> {
    /// Derive session keys and verify the card's INITIALIZE UPDATE cryptogram.
    pub fn begin(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
        cryptogram: &[u8; 8],
    ) -> Result<Self, Error> {
        let mut state = State::explicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_HOST)?;
        dispatch!(state, "scp01-host" => TC_SCP01_session_authenticate_peer,
                  "scp02-host" => TC_SCP02_session_authenticate_peer, span(cryptogram))?;
        Ok(Self(state))
    }

    /// Build EXTERNAL AUTHENTICATE with the secure messaging CLA and level byte.
    /// Send the returned command before using the confirmation stage. A refused
    /// class or level returns [TransitionError::Rejected] with the handshake.
    /// Other errors clear the session.
    pub fn external_authenticate(
        mut self,
        cla: u8,
        security: SecurityLevel,
    ) -> Result<(HostConfirmation<'a>, ExternalAuthenticate), TransitionError<Self>> {
        let mut data = [0; 16];
        let mut native = core::mem::MaybeUninit::<sys::TC_SCP_command>::uninit();
        let built = dispatch!(self.0, "scp01-host" => TC_SCP01_host_external_command,
                  "scp02-host" => TC_SCP02_host_external_command,
                  cla, security as u8, buffer(&mut data), native.as_mut_ptr());
        if let Err(error) = built {
            // The native session keeps this state after a refusal and leaves it
            // when it clears itself.
            return Err(if self.0.awaits_authentication() {
                TransitionError::Rejected { state: self, error }
            } else {
                TransitionError::Failed(error)
            });
        }
        // SAFETY: On success the native function initializes the command descriptor.
        let native = unsafe { native.assume_init() };
        let command = ExternalAuthenticate {
            header: [native.cla, native.ins, native.p1, native.p2],
            data,
        };
        Ok((HostConfirmation(self.0), command))
    }

    /// Send EXTERNAL AUTHENTICATE over a bounded APDU channel. A refusal before
    /// anything is sent returns [TransitionError::Rejected] with the handshake.
    /// A failed authentication or ambiguous transmission clears the session.
    pub fn activate_over(
        self,
        channel: &mut Channel<'_, impl Transport>,
        cla: u8,
        security: SecurityLevel,
    ) -> Result<Host<'a>, TransitionError<Self>> {
        let mut answer = [0; 2];
        // The command carries the host cryptogram and the MAC.
        if let Err(error) = channel.admit_proprietary(16, 0, answer.len()) {
            return Err(TransitionError::Rejected { state: self, error });
        }
        let (pending, command) = self.external_authenticate(cla, security)?;
        let response = channel.exchange_proprietary(&command.command(), &mut answer)?;
        Ok(pending.finish(response)?)
    }
}

#[cfg(tc_scp_tdea_host)]
/// A host awaiting the status word of EXTERNAL AUTHENTICATE.
pub struct HostConfirmation<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
crate::opaque_debug!(['a] HostConfirmation<'a>, HostConfirmation);

#[cfg(tc_scp_tdea_host)]
impl<'a> HostConfirmation<'a> {
    /// Confirm that the card accepted authentication and activate the host.
    pub fn finish(mut self, response: Response<'_>) -> Result<Host<'a>, Error> {
        if !response.data().is_empty() {
            return Err(Error::Invalid);
        }
        let status_word = u16::from_be_bytes(response.status().to_bytes());
        dispatch!(self.0, "scp01-host" => TC_SCP01_host_external_finish,
                  "scp02-host" => TC_SCP02_host_external_finish, status_word)?;
        Ok(Host(self.0))
    }
}

#[cfg(tc_scp_tdea_card)]
/// A card awaiting an authenticated EXTERNAL AUTHENTICATE command.
pub struct CardAuthentication<'a>(State<'a>);

#[cfg(tc_scp_tdea_card)]
crate::opaque_debug!(['a] CardAuthentication<'a>, CardAuthentication);

#[cfg(tc_scp_tdea_card)]
impl<'a> CardAuthentication<'a> {
    /// Derive the session keys and return the INITIALIZE UPDATE cryptogram.
    pub fn begin(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
    ) -> Result<(Self, [u8; 8]), Error> {
        let mut state = State::explicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_CARD)?;
        let mut data = [0; 8];
        dispatch!(state, "scp01-card" => TC_SCP01_card_session_cryptogram,
                  "scp02-card" => TC_SCP02_card_session_cryptogram, buffer(&mut data))?;
        Ok((Self(state), data))
    }

    /// Verify the complete EXTERNAL AUTHENTICATE command and activate the card.
    pub fn accept(mut self, command: Command<'_>) -> Result<Card<'a>, Error> {
        dispatch!(self.0, "scp01-card" => TC_SCP01_card_external_accept,
                  "scp02-card" => TC_SCP02_card_external_accept, scp_command_parts(&command).0)?;
        Ok(Card(self.0))
    }
}

/// The wire Le of a protected command, widened for a response MAC.
#[cfg(tc_scp_tdea_host)]
fn wire_ne(clear_ne: u32, mac_bytes: usize) -> u32 {
    match mac_bytes {
        0 => clear_ne,
        _ => clear_ne.saturating_add(mac_bytes as u32).min(256),
    }
}

#[cfg(tc_scp_tdea_host)]
/// An active off-card secure channel. Dropping it wipes its session keys.
pub struct Host<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
crate::opaque_debug!(['a] Host<'a>, Host);

#[cfg(tc_scp_tdea_host)]
impl<'a> Host<'a> {
    /// The SCP02 session data encryption key, used to wrap keys for PUT KEY.
    /// SCP01 has none and uses the static key.
    #[cfg(tc_capability = "scp02-host")]
    pub fn data_encryption_key(&self) -> Option<&[u8; 16]> {
        self.0.scp02_data_encryption_key()
    }

    /// Terminate an uncertain exchange and release the wiped session storage.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Start an implicit SCP02 host session with the selected AID and counter.
    #[cfg(tc_capability = "scp02-host")]
    pub fn implicit(storage: &'a mut SessionStorage, input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_HOST).map(Self)
    }

    /// Protect a short command. The returned command borrows `output` and
    /// keeps the requested response length, widened for a response MAC.
    /// A 260-byte buffer holds any supported protected command.
    pub fn protect<'out>(
        &mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<Command<'out>, Error> {
        let (native, clear_ne) = scp_command_parts(command);
        let mac = self.response_mac_bytes();
        let mut written = 0;
        dispatch!(self.0, "scp01-host" => TC_SCP01_command_protect,
                  "scp02-host" => TC_SCP02_command_protect,
                  native, buffer(output), &mut written)?;
        let encoded = output.get(..written).ok_or(Error::NativeFailure)?;
        let [class, instruction, p1, p2, _, data @ ..] = encoded else {
            return Err(Error::NativeFailure);
        };
        let protected = Command::new(*class, *instruction, [*p1, *p2]).with_data(data);
        let expected = wire_ne(clear_ne, mac);
        Ok(match core::num::NonZeroU32::new(expected) {
            Some(expected) => protected.expecting(expected),
            None => protected,
        })
    }

    /// The data length `protect` produces: the data, padded to whole blocks
    /// under command encryption, then the C-MAC.
    fn protected_data_bytes(&mut self, clear: usize) -> usize {
        let security = each_session!(self.0.session(), raw => raw.security_level, empty => 0);
        // The command encryption bit of the security level.
        let encryption =
            SecurityLevel::CommandEncryption as u8 & !(SecurityLevel::CommandMac as u8);
        let encrypted = clear != 0 && security & encryption != 0;
        let body = if encrypted {
            clear.saturating_add(8) & !7
        } else {
            clear
        };
        body.saturating_add(8)
    }

    fn response_mac_bytes(&mut self) -> usize {
        match self.0.session() {
            #[cfg(tc_scp02)]
            Native::Scp02(raw) if raw.rmac_active != 0 => 8,
            _ => 0,
        }
    }

    /// Protect, send and verify one command. `output` must hold the largest
    /// response the command requests. It and the channel's limits are checked
    /// before the command is protected, and a refusal keeps the session. A
    /// failure after transmission clears the session.
    pub fn exchange<'out>(
        &mut self,
        channel: &mut Channel<'_, impl Transport>,
        command: &Command<'_>,
        scratch: &mut SecureExchangeScratch<'_>,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let mac = self.response_mac_bytes();
        let clear_ne = scp_command_parts(command).1;
        let wire = scratch.response.len().saturating_sub(2 + mac);
        let required = (clear_ne as usize).min(wire);
        if output.len() < required {
            return Err(Error::Limit);
        }
        channel.admit_proprietary(
            self.protected_data_bytes(command.data().len()),
            wire_ne(clear_ne, mac),
            scratch.response.len(),
        )?;
        let protected = self.protect(command, scratch.command)?;
        let result = channel
            .exchange_proprietary(&protected, scratch.response)
            .map(|response| (response.data().len(), response.status()));
        let result = result.and_then(|(length, status_word)| {
            #[cfg(tc_capability = "scp02-host")]
            if mac != 0 {
                // C verifies the MAC over data and status as one span.
                let end = length.checked_add(2).ok_or(Error::NativeFailure)?;
                scratch
                    .response
                    .get_mut(length..end)
                    .ok_or(Error::Limit)?
                    .copy_from_slice(&status_word.to_bytes());
                let response = scratch.response.get(..end).ok_or(Error::NativeFailure)?;
                return self.unprotect_response(command, response, output);
            }
            let data = scratch.response.get(..length).ok_or(Error::NativeFailure)?;
            let clear = output.get_mut(..length).ok_or(Error::Limit)?;
            clear.copy_from_slice(data);
            Ok(Response::from_parts(clear, status_word))
        });
        if result.is_err() {
            self.0.storage.clear();
        }
        result
    }

    /// Verify the received SCP02 response and extract its data and status word.
    /// Supply the original command and the complete response including its status word.
    #[cfg(tc_capability = "scp02-host")]
    pub fn unprotect_response<'out>(
        &mut self,
        command: &Command<'_>,
        response: &[u8],
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let Native::Scp02(raw) = self.0.session() else {
            return Err(Error::Unsupported);
        };
        let mut written = 0;
        let mut status_word = 0;
        // SAFETY: The command and response stay borrowed while C writes separate outputs.
        status(unsafe {
            sys::TC_SCP02_response_unprotect(
                raw,
                scp_command_parts(command).0,
                span(response),
                buffer(output),
                &mut written,
                &mut status_word,
            )
        })?;
        Ok(Response::from_parts(
            output.get(..written).ok_or(Error::NativeFailure)?,
            crate::apdu::StatusWord::from_bytes(status_word.to_be_bytes()),
        ))
    }

    /// Enable SCP02 R-MAC once the BEGIN R-MAC command has completed with `9000`.
    /// Its response carries no R-MAC, so response protection
    /// starts with the next command.
    #[cfg(tc_capability = "scp02-host")]
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Verify the card's END R-MAC response before applying the transition.
    /// Success requires status 0x9000 and an eight-byte MAC. Pass an empty slice
    /// if the card returned only a status word. Rejection wipes the session.
    #[cfg(tc_capability = "scp02-host")]
    pub fn finish_response_mac(
        &mut self,
        command: &Command<'_>,
        response: Response<'_>,
    ) -> Result<(), Error> {
        let status_word = u16::from_be_bytes(response.status().to_bytes());
        let received = response.data();
        let Native::Scp02(raw) = self.0.session() else {
            return Err(Error::Unsupported);
        };
        // SAFETY: C reads the original command and response MAC during this call only.
        status(unsafe {
            sys::TC_SCP02_host_end_rmac(
                raw,
                scp_command_parts(command).0,
                status_word,
                span(received),
            )
        })
    }
}

#[cfg(tc_scp_tdea_card)]
/// An active card-side secure channel. Dropping it wipes its session keys.
pub struct Card<'a>(State<'a>);

#[cfg(tc_scp_tdea_card)]
crate::opaque_debug!(['a] Card<'a>, Card);

#[cfg(tc_scp_tdea_card)]
impl<'a> Card<'a> {
    /// The SCP02 session data encryption key, used to wrap keys for PUT KEY.
    /// SCP01 has none and uses the static key.
    #[cfg(tc_capability = "scp02-card")]
    pub fn data_encryption_key(&self) -> Option<&[u8; 16]> {
        self.0.scp02_data_encryption_key()
    }

    /// Terminate an uncertain exchange and release the wiped session storage.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Start an implicit SCP02 card session with the selected AID and counter.
    #[cfg(tc_capability = "scp02-card")]
    pub fn implicit(storage: &'a mut SessionStorage, input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_CARD).map(Self)
    }

    /// Authenticate the received short APDU, with or without its Le byte, and return
    /// its header and borrowed data.
    pub fn unprotect<'out>(
        &mut self,
        apdu: &[u8],
        plaintext: &'out mut [u8],
    ) -> Result<Command<'out>, Error> {
        let mut decoded = core::mem::MaybeUninit::<sys::TC_SCP_command>::uninit();
        dispatch!(self.0, "scp01-card" => TC_SCP01_command_unprotect,
                  "scp02-card" => TC_SCP02_command_unprotect,
                  span(apdu), buffer(plaintext), decoded.as_mut_ptr())?;
        // SAFETY: The native command borrows a prefix of the caller's plaintext buffer.
        let decoded = unsafe { decoded.assume_init() };
        command_from_scp(decoded, 0, plaintext)
    }

    /// Protect an SCP02 response, including its status word.
    /// Supply the decoded command that produced this response.
    #[cfg(tc_capability = "scp02-card")]
    pub fn protect_response<'out>(
        &mut self,
        command: &Command<'_>,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let status_word = u16::from_be_bytes(response.status().to_bytes());
        let data = response.data();
        let Native::Scp02(raw) = self.0.session() else {
            return Err(Error::Unsupported);
        };
        let mut written = 0;
        // SAFETY: C receives actual output capacity and disjoint command and data spans.
        status(unsafe {
            sys::TC_SCP02_response_protect(
                raw,
                scp_command_parts(command).0,
                span(data),
                status_word,
                buffer(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(Error::NativeFailure)
    }

    /// Enable SCP02 R-MAC after accepting the BEGIN R-MAC command and before
    /// answering `9000` alone. Response protection starts with the next command.
    #[cfg(tc_capability = "scp02-card")]
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Return the current response MAC and apply the card's END R-MAC transition.
    #[cfg(tc_capability = "scp02-card")]
    pub fn end_response_mac(&mut self, command: Command<'_>) -> Result<[u8; 8], Error> {
        let Native::Scp02(raw) = self.0.session() else {
            return Err(Error::Unsupported);
        };
        let mut value = [0; 8];
        // SAFETY: The session exclusively borrows scratch and the output holds a full MAC.
        status(unsafe {
            sys::TC_SCP02_card_end_rmac(raw, scp_command_parts(&command).0, buffer(&mut value))
        })?;
        Ok(value)
    }
}

#[cfg(tc_scp02)]
impl State<'_> {
    fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        let Native::Scp02(raw) = self.session() else {
            return Err(Error::Unsupported);
        };
        // SAFETY: The command spans remain live while C updates the owned session.
        status(unsafe { sys::TC_SCP02_begin_rmac(raw, scp_command_parts(&command).0) })
    }
}
