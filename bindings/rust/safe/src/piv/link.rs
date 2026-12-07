// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate-live",
    tc_capability = "twic-legacy-authenticate-live"
))]
mod credential_objects;
#[cfg(tc_capability = "piv-federal-authenticate")]
pub mod federal_authentication;
#[cfg(tc_piv_inventory)]
pub mod inventory;
#[cfg(tc_piv_key_proof)]
pub mod key_proof;
#[cfg(tc_capability = "twic-legacy-authenticate-live")]
pub mod legacy_authentication;
#[cfg(tc_capability = "twic-nexgen-authenticate")]
pub mod nexgen_authentication;
#[cfg(tc_piv_sm_link)]
pub mod secure;
#[cfg(any(
    tc_capability = "twic-nexgen-authenticate",
    tc_capability = "twic-legacy-authenticate-live"
))]
mod twic_authentication;
#[cfg(any(tc_capability = "piv-select", tc_capability = "twic-select"))]
use super::Application;
use super::CardLimits;
#[cfg(tc_capability = "piv-link-state")]
use super::CardProfile;
#[cfg(tc_piv_verify)]
use super::PinReference;
#[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
use super::TwicCompatibility;
#[cfg(tc_piv_data)]
use crate::borrowed_span;
use crate::card_transport::native_transport;
pub use crate::card_transport::{
    LengthFormat, Transport, TransportError, SHORT_COMMAND_SCRATCH_BYTES,
};
#[cfg(any(tc_piv_data, tc_capability = "piv-pin-verify"))]
use crate::span;
use crate::{buffer, status, Error};
#[cfg(tc_capability = "piv-link-state")]
use core::num::NonZeroU16;
use core::{
    marker::PhantomData,
    mem::MaybeUninit,
    num::{NonZeroU32, NonZeroUsize},
};
use tiny_crypto_c_sys as sys;

/// Scratch bytes for an extended-length link with the configured capabilities.
pub const EXTENDED_COMMAND_SCRATCH_BYTES: usize =
    sys::tc_rust_piv_sizes_TC_RUST_PIV_EXTENDED_SCRATCH as usize;

/// Card interface, used to enforce contactless access rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interface {
    Contact,
    Contactless,
}

impl Interface {
    fn native(self) -> sys::TC_PIV_interface {
        match self {
            Self::Contact => sys::TC_PIV_interface_TC_PIV_CONTACT,
            Self::Contactless => sys::TC_PIV_interface_TC_PIV_CONTACTLESS,
        }
    }
}

/// Interface, APDU limits and exchange budget for one card link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkOptions {
    pub interface: Interface,
    pub format: LengthFormat,
    /// Total transmissions, including GET RESPONSE and retry queries.
    pub exchanges: NonZeroUsize,
    pub limits: CardLimits,
    /// Requested response data bytes. The default is 256.
    pub response_bytes: Option<NonZeroU32>,
}

impl LinkOptions {
    /// Use the default response length and no card-specific limits.
    pub fn new(interface: Interface, format: LengthFormat, exchanges: NonZeroUsize) -> Self {
        Self {
            interface,
            format,
            exchanges,
            limits: CardLimits::default(),
            response_bytes: None,
        }
    }
}

/// Failures that can occur while communicating with a card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardError {
    /// The card answered with this status word.
    Status(u16),
    /// Link state, access rules or the retry floor prevent the operation.
    Refused,
    /// The transport failed or the link stopped. Delivery may be uncertain.
    Transport,
    /// Invalid data, configuration, or a resource limit.
    Library(Error),
}

impl From<Error> for CardError {
    fn from(error: Error) -> Self {
        Self::Library(error)
    }
}

impl core::fmt::Display for CardError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Status(word) => write!(f, "card status {word:04X}"),
            Self::Refused => f.write_str("card operation refused"),
            Self::Transport => f.write_str("card transport failed or link stopped"),
            Self::Library(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for CardError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            _ => None,
        }
    }
}

/// Caller-owned storage for one initialized link.
pub struct LinkWorkspace(MaybeUninit<sys::TC_PIV_link>);

impl LinkWorkspace {
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for LinkWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// A card link that borrows its workspace, transport and command scratch.
/// Dropping the link clears its state and wipes the command scratch.
pub struct Link<'a, T: Transport> {
    workspace: &'a mut LinkWorkspace,
    borrowed: PhantomData<(&'a mut T, &'a mut [u8])>,
}

#[cfg(any(
    tc_capability = "piv-select",
    tc_capability = "piv-get-data",
    tc_piv_verify
))]
const PIV_APPLICATION: sys::TC_PIV_application_id =
    sys::TC_PIV_application_id_TC_PIV_APPLICATION_PIV;
#[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
const TWIC_APPLICATION: sys::TC_PIV_application_id =
    sys::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC;

impl<'a, T: Transport> Link<'a, T> {
    /// Open a link with no application selected.
    ///
    /// A short link needs [SHORT_COMMAND_SCRATCH_BYTES]. An extended link
    /// needs [EXTENDED_COMMAND_SCRATCH_BYTES] or its configured command limit
    /// if smaller.
    pub fn new(
        workspace: &'a mut LinkWorkspace,
        transport: &'a mut T,
        scratch: &'a mut [u8],
        options: LinkOptions,
    ) -> Result<Self, Error> {
        let raw = sys::TC_PIV_link_options {
            channel: sys::TC_APDU_channel_options {
                format: options.format.native(),
                flags: 0,
                exchanges: options.exchanges.get(),
                max_command_bytes: options.limits.command_bytes.map_or(0, NonZeroUsize::get),
                max_response_bytes: options.limits.response_bytes.map_or(0, NonZeroUsize::get),
            },
            interface: options.interface.native(),
            response_ne: options.response_bytes.map_or(0, NonZeroU32::get),
        };
        // The callback context and scratch stay exclusively borrowed until Drop.
        status(unsafe {
            sys::TC_PIV_link_init(
                workspace.0.as_mut_ptr(),
                native_transport(transport),
                &raw,
                buffer(scratch),
            )
        })?;
        Ok(Self {
            workspace,
            borrowed: PhantomData,
        })
    }

    #[cfg(any(tc_piv_select, tc_piv_sm_link, tc_piv_key_proof, tc_piv_inventory))]
    fn check(&self, result: sys::TC_PIV_result) -> Result<(), CardError> {
        match result {
            sys::TC_result_TC_RESULT_CARD_STATUS => Err(CardError::Status(unsafe {
                sys::tc_piv_link_status(self.workspace.0.as_ptr())
            })),
            sys::TC_result_TC_RESULT_REFUSED => Err(CardError::Refused),
            sys::TC_result_TC_RESULT_ERROR => Err(CardError::Transport),
            other => status(other).map_err(CardError::from),
        }
    }

    #[cfg(any(
        tc_piv_data,
        tc_capability = "piv-link-state",
        tc_piv_vci,
        all(tc_piv_sm_link, tc_capability = "piv-inventory"),
        all(tc_piv_sm_link, tc_piv_key_proof),
        all(tc_piv_sm_link, tc_piv_verify)
    ))]
    fn state(&self) -> sys::TC_PIV_link_info {
        let mut info = MaybeUninit::uninit();
        unsafe {
            sys::tc_piv_link_info_get(self.workspace.0.as_ptr(), info.as_mut_ptr());
            info.assume_init()
        }
    }

    #[cfg(tc_capability = "piv-link-state")]
    /// Status of the last completed command when available.
    pub fn last_status(&self) -> Option<NonZeroU16> {
        NonZeroU16::new(unsafe { sys::TC_PIV_link_status(self.workspace.0.as_ptr()) })
    }

    #[cfg(tc_capability = "piv-link-state")]
    /// Read the access state maintained by the link.
    pub fn info(&self) -> Result<LinkInfo, Error> {
        let state = self.state();
        Ok(LinkInfo {
            interface: match state.interface {
                sys::TC_PIV_interface_TC_PIV_CONTACT => Interface::Contact,
                sys::TC_PIV_interface_TC_PIV_CONTACTLESS => Interface::Contactless,
                _ => return Err(Error::NativeFailure),
            },
            selected: match state.application {
                sys::TC_PIV_application_id_TC_PIV_APPLICATION_NONE => None,
                _ => Some(CardProfile::from_native(state.profile)?),
            },
            pin_verified: state.pin_verified != 0,
            secure_messaging: state.secured != 0,
            secure_messaging_lost: state.sm_lost != 0,
            virtual_contact: state.vci != 0,
            advertised_suite: (state.sm_suite != 0).then_some(state.sm_suite),
        })
    }

    #[cfg(tc_piv_select)]
    fn select(
        &mut self,
        application: sys::TC_PIV_application_id,
        flags: core::ffi::c_uint,
        response: &mut [u8],
    ) -> Result<sys::TC_PIV_application, CardError> {
        let mut properties = MaybeUninit::uninit();
        let result = unsafe {
            sys::tc_piv_select(
                self.workspace.0.as_mut_ptr(),
                application,
                flags,
                buffer(response),
                properties.as_mut_ptr(),
            )
        };
        self.check(result)?;
        Ok(unsafe { properties.assume_init() })
    }

    /// Select the PIV application and read its properties.
    #[cfg(tc_capability = "piv-select")]
    pub fn select_piv<'r>(&mut self, response: &'r mut [u8]) -> Result<Application<'r>, CardError> {
        let application = self.select(PIV_APPLICATION, 0, response)?;
        Ok(Application::from_native(response, application)?)
    }

    /// Select the TWIC application and read its properties.
    #[cfg(tc_capability = "twic-select")]
    pub fn select_twic<'r>(
        &mut self,
        compatibility: TwicCompatibility,
        response: &'r mut [u8],
    ) -> Result<Application<'r>, CardError> {
        let application = self.select(TWIC_APPLICATION, compatibility.native(), response)?;
        Ok(Application::from_native(response, application)?)
    }

    /// Select PIV before issuing the enabled data or verification commands.
    #[cfg(all(
        not(tc_capability = "piv-select"),
        any(tc_capability = "piv-get-data", tc_piv_verify)
    ))]
    pub fn prepare_piv(&mut self, response: &mut [u8]) -> Result<(), CardError> {
        self.select(PIV_APPLICATION, 0, response).map(|_| ())
    }

    /// Select TWIC before issuing the enabled data commands.
    #[cfg(all(not(tc_capability = "twic-select"), tc_capability = "twic-get-data"))]
    pub fn prepare_twic(
        &mut self,
        compatibility: TwicCompatibility,
        response: &mut [u8],
    ) -> Result<(), CardError> {
        self.select(TWIC_APPLICATION, compatibility.native(), response)
            .map(|_| ())
    }

    #[cfg(tc_piv_data)]
    fn get_data<'r>(
        &mut self,
        application: sys::TC_PIV_application_id,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        if self.state().application != application {
            return Err(CardError::Refused);
        }
        let mut object = MaybeUninit::uninit();
        let result = unsafe {
            sys::TC_PIV_get_data(
                self.workspace.0.as_mut_ptr(),
                span(encoded_tag),
                buffer(response),
                object.as_mut_ptr(),
            )
        };
        self.check(result)?;
        let raw = unsafe { object.assume_init() };
        let form = match sys::TC_PIV_object_form::from(raw.form) {
            sys::TC_PIV_object_form_TC_PIV_FORM_CONTAINER => ObjectForm::Container,
            sys::TC_PIV_object_form_TC_PIV_FORM_TEMPLATE => ObjectForm::Template,
            sys::TC_PIV_object_form_TC_PIV_FORM_NONE => ObjectForm::NoData,
            _ => return Err(Error::NativeFailure.into()),
        };
        let (encoded, value) = if form == ObjectForm::NoData {
            (&[][..], &[][..])
        } else {
            (
                borrowed_span(response, raw.encoded)?,
                borrowed_span(response, raw.value)?,
            )
        };
        Ok(DataObject {
            form,
            encoded,
            value,
            status_word: raw.status,
        })
    }

    /// Read one object from the selected PIV application.
    #[cfg(tc_capability = "piv-get-data")]
    pub fn get_piv_data<'r>(
        &mut self,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        self.get_data(PIV_APPLICATION, encoded_tag, response)
    }

    /// Read one object from the selected TWIC application.
    #[cfg(tc_capability = "twic-get-data")]
    pub fn get_twic_data<'r>(
        &mut self,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        self.get_data(TWIC_APPLICATION, encoded_tag, response)
    }

    /// Query verification state without supplying a PIN or pairing code.
    #[cfg(tc_capability = "piv-verify-status")]
    pub fn verify_status(&mut self, reference: Reference) -> Result<Verification, CardError> {
        let mut answer = MaybeUninit::uninit();
        let result = unsafe {
            sys::TC_PIV_verify_status(
                self.workspace.0.as_mut_ptr(),
                reference.native(),
                answer.as_mut_ptr(),
            )
        };
        self.check(result)?;
        Ok(Verification::from_native(unsafe { answer.assume_init() }))
    }

    /// Query the card, then submit 6–8 ASCII digits at most once.
    ///
    /// The native command requires a known retry count at or above
    /// `minimum_retries` (2–15). An already verified reference needs no PIN
    /// submission. A transport error can leave delivery uncertain.
    #[cfg(tc_capability = "piv-pin-verify")]
    pub fn verify_pin(
        &mut self,
        reference: PinReference,
        digits: &[u8],
        minimum_retries: u8,
    ) -> Result<PinVerification, CardError> {
        let mut answer = MaybeUninit::uninit();
        let result = unsafe {
            sys::TC_PIV_pin_verify(
                self.workspace.0.as_mut_ptr(),
                reference.native(),
                span(digits),
                minimum_retries.into(),
                answer.as_mut_ptr(),
            )
        };
        self.check(result)?;
        let answer = unsafe { answer.assume_init() };
        Ok(if answer.submitted != 0 {
            PinVerification::Submitted
        } else {
            PinVerification::AlreadyVerified
        })
    }
}

impl<T: Transport> Drop for Link<'_, T> {
    fn drop(&mut self) {
        unsafe { sys::TC_PIV_link_clear(self.workspace.0.as_mut_ptr()) };
    }
}

/// Access state tracked for the selected application.
#[cfg(tc_capability = "piv-link-state")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkInfo {
    pub interface: Interface,
    pub selected: Option<CardProfile>,
    pub pin_verified: bool,
    pub secure_messaging: bool,
    pub secure_messaging_lost: bool,
    pub virtual_contact: bool,
    pub advertised_suite: Option<u8>,
}

/// Framing of a successful GET DATA response.
#[cfg(tc_piv_data)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectForm {
    /// The card returned a 53 wrapper.
    Container,
    /// The card returned the requested tag.
    Template,
    /// The TWIC card returned success with no data bytes.
    NoData,
}

/// Borrowed GET DATA response with any trailing padding removed.
#[cfg(tc_piv_data)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataObject<'a> {
    pub form: ObjectForm,
    pub encoded: &'a [u8],
    pub value: &'a [u8],
    pub status_word: u16,
}

/// Reference to query with a data-free PIV VERIFY command.
#[cfg(tc_capability = "piv-verify-status")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    Pin(PinReference),
    PairingCode,
}

#[cfg(tc_capability = "piv-verify-status")]
impl Reference {
    fn native(self) -> u8 {
        match self {
            Self::Pin(pin) => pin.native(),
            Self::PairingCode => 0x98,
        }
    }
}

/// Verification state reported by the card.
#[cfg(tc_capability = "piv-verify-status")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    Verified,
    Unverified { retries: Option<u8> },
}

#[cfg(tc_capability = "piv-verify-status")]
impl Verification {
    fn from_native(raw: sys::TC_PIV_reference_status) -> Self {
        if raw.verified != 0 {
            Self::Verified
        } else {
            Self::Unverified {
                retries: (raw.retries_known != 0).then_some(raw.retries as u8),
            }
        }
    }
}

/// How a PIV PIN verification completed successfully.
#[cfg(tc_capability = "piv-pin-verify")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinVerification {
    AlreadyVerified,
    Submitted,
}
