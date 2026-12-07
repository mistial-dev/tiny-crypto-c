// SPDX-License-Identifier: GPL-2.0-or-later
//! Client-side PIV secure messaging with caller-managed framing and trust.
//!
//! Store the session and workspace in caller-owned memory. Authenticate the
//! card's exact encoded CVC with your trust policy before completing the
//! handshake. Close the session if the card is removed or delivery is uncertain.

use crate::{buffer, execution::with_random, span, status, Entropy, Error};
use core::{mem::MaybeUninit, slice};
use tiny_crypto_c_sys as ffi;

/// Enabled PIV secure messaging cipher suites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Suite {
    /// P-256, SHA-256 and AES-128.
    #[cfg(tc_capability = "piv-sm-cs2")]
    Cs2,
    /// P-384, SHA-384 and AES-256.
    #[cfg(tc_capability = "piv-sm-cs7")]
    Cs7,
}

impl Suite {
    pub(super) fn native(self) -> ffi::TC_PIV_SM_suite {
        match self {
            #[cfg(tc_capability = "piv-sm-cs2")]
            Self::Cs2 => ffi::TC_PIV_SM_suite_TC_PIV_SM_CS2,
            #[cfg(tc_capability = "piv-sm-cs7")]
            Self::Cs7 => ffi::TC_PIV_SM_suite_TC_PIV_SM_CS7,
        }
    }
}

/// Backing storage for one handshake or session. Its keys stay private.
pub struct SessionStorage {
    state: MaybeUninit<ffi::TC_PIV_SM>,
}

impl SessionStorage {
    pub const fn new() -> Self {
        Self {
            state: MaybeUninit::uninit(),
        }
    }

    /// Generate an ephemeral key and start a handshake using the selected suite.
    pub fn begin(
        &mut self,
        suite: Suite,
        host_id: &[u8; 8],
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
    ) -> Result<Handshake<'_>, Error> {
        let lease = Lease { storage: self };
        let mut fields = MaybeUninit::uninit();
        let result = with_random(entropy, |random| {
            // SAFETY: C initializes the session and output. The callback and all
            // input and output borrows remain valid and disjoint for the call.
            unsafe {
                ffi::TC_PIV_SM_begin(
                    lease.storage.state.as_mut_ptr(),
                    suite.native(),
                    host_id.as_ptr(),
                    random,
                    fields.as_mut_ptr(),
                    workspace.0.as_mut_ptr(),
                )
            }
        })?;
        status(result)?;
        // SAFETY: success initializes both host fields with spans into the lease.
        let fields = unsafe { fields.assume_init() };
        Ok(Handshake { lease, fields })
    }

    #[cfg(tc_piv_sm_link)]
    pub(super) fn native_ptr(&mut self) -> *mut ffi::TC_PIV_SM {
        self.state.as_mut_ptr()
    }

    fn clear(&mut self) {
        // SAFETY: native clear writes the complete object and accepts uninitialized storage.
        unsafe { ffi::TC_PIV_SM_clear(self.state.as_mut_ptr()) };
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

struct Lease<'s> {
    storage: &'s mut SessionStorage,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.storage.clear();
    }
}

/// Scratch space reusable between secure messaging calls and sessions.
pub struct Workspace(MaybeUninit<ffi::TC_PIV_SM_workspace>);

impl Workspace {
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    #[cfg(tc_piv_sm_link)]
    pub(super) fn native_ptr(&mut self) -> *mut ffi::TC_PIV_SM_workspace {
        self.0.as_mut_ptr()
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // SAFETY: native zeroization only writes this workspace's bytes.
        unsafe {
            ffi::TC_secure_zero(self.0.as_mut_ptr().cast(), core::mem::size_of_val(&self.0));
        }
    }
}

/// An ephemeral handshake that awaits a response from the card.
#[must_use = "dropping the handshake clears the ephemeral key"]
pub struct Handshake<'s> {
    lease: Lease<'s>,
    fields: ffi::TC_PIV_SM_handshake,
}

impl<'s> Handshake<'s> {
    /// Host identifier to encode in the handshake request.
    pub fn host_identifier(&self) -> &[u8; 8] {
        // SAFETY: begin returns exactly eight bytes inside the leased session.
        unsafe { &*self.fields.host_identifier.data.cast::<[u8; 8]>() }
    }

    /// Ephemeral public key to encode in the handshake request, as an uncompressed SEC 1 point.
    pub fn public_key(&self) -> &[u8] {
        let key = &self.fields.public_key;
        // SAFETY: begin returns initialized bytes inside the leased session.
        unsafe { slice::from_raw_parts(key.data, key.length) }
    }

    /// Confirm the card holds the authenticated key and derive traffic keys.
    pub fn finish(
        self,
        peer: AuthenticatedPeer<'_>,
        workspace: &mut Workspace,
    ) -> Result<Session<'s>, Error> {
        let response = ffi::TC_PIV_SM_peer {
            certificate: span(peer.response.certificate),
            nonce: span(peer.response.nonce),
            cryptogram: span(peer.response.cryptogram),
            card_control: peer.response.card_control,
        };
        // SAFETY: the handshake owns its session and all input borrows survive the call.
        status(unsafe {
            ffi::TC_PIV_SM_finish(
                self.lease.storage.state.as_mut_ptr(),
                &response,
                span(peer.key),
                workspace.0.as_mut_ptr(),
            )
        })?;
        Ok(Session { lease: self.lease })
    }
}

/// Decoded peer response. Keep the card's original CVC encoding and control byte.
pub struct PeerResponse<'a> {
    pub certificate: &'a [u8],
    pub nonce: &'a [u8],
    pub cryptogram: &'a [u8; 16],
    pub card_control: u8,
}

impl<'a> PeerResponse<'a> {
    /// Run the application's trust policy over this exact CVC.
    ///
    /// Return the card's authenticated uncompressed SEC 1 public key only after
    /// validating the CVC and its binding to the intended peer. A policy can
    /// verify a signature chain or compare the exact CVC against a trusted pin.
    pub fn authenticate_with<E>(
        self,
        validate: impl FnOnce(&'a [u8]) -> Result<&'a [u8], E>,
    ) -> Result<AuthenticatedPeer<'a>, E> {
        let key = validate(self.certificate)?;
        Ok(AuthenticatedPeer {
            response: self,
            key,
        })
    }
}

/// A response paired with a public key accepted by the caller's trust policy.
pub struct AuthenticatedPeer<'a> {
    response: PeerResponse<'a>,
    key: &'a [u8],
}

/// Framed data authenticated immediately before and after the ciphertext.
#[derive(Clone, Copy, Default)]
pub struct Frame<'a> {
    pub before: &'a [&'a [u8]],
    pub after: &'a [&'a [u8]],
}

const MAX_SPANS: usize = ffi::TC_PIV_SM_AUTHENTICATED_SPANS_MAX as usize;

impl Frame<'_> {
    fn native(
        self,
        ciphertext: ffi::TC_bytes,
    ) -> Result<([ffi::TC_bytes; MAX_SPANS], usize), Error> {
        let count = self.before.len().saturating_add(self.after.len());
        let total = count.saturating_add(usize::from(ciphertext.length != 0));
        if total > MAX_SPANS {
            return Err(Error::Limit);
        }
        let mut spans = core::array::from_fn(|_| span(&[]));
        let ciphertext = (ciphertext.length != 0).then_some(ciphertext);
        for (destination, source) in spans.iter_mut().zip(
            self.before
                .iter()
                .map(|bytes| span(bytes))
                .chain(ciphertext)
                .chain(self.after.iter().map(|bytes| span(bytes))),
        ) {
            *destination = source;
        }
        Ok((spans, total))
    }
}

/// Number of output bytes needed to encrypt a command, including padding.
pub fn ciphertext_size(plaintext_length: usize) -> Result<usize, Error> {
    let mut size = 0;
    // SAFETY: C receives a writable output pointer and a length value.
    status(unsafe { ffi::TC_PIV_SM_ciphertext_size(plaintext_length, &mut size) })?;
    Ok(size)
}

/// Established session. Drop it to clear the keys and counters.
pub struct Session<'s> {
    lease: Lease<'s>,
}

impl<'s> Session<'s> {
    /// Compare a candidate CVC against the exact certificate bound to this session.
    pub fn peer_matches(&self, certificate: &[u8]) -> bool {
        // SAFETY: both inputs remain live for the call.
        unsafe {
            ffi::TC_PIV_SM_peer_matches(self.lease.storage.state.as_ptr(), span(certificate)) != 0
        }
    }

    /// Encrypt and authenticate a framed command, then await its response.
    ///
    /// Put the encoded framing fields around the ciphertext with `frame`. The
    /// ciphertext and eight-byte tag are returned separately for the transport.
    pub fn protect<'a, 'out>(
        &'a mut self,
        plaintext: &[u8],
        frame: Frame<'_>,
        ciphertext: &'out mut [u8],
        workspace: &mut Workspace,
    ) -> Result<(&'out [u8], Pending<'a, 's>), Error> {
        let needed = ciphertext_size(plaintext.len())?;
        let output = ciphertext.get_mut(..needed).ok_or(Error::Limit)?;
        let output_buffer = buffer(output);
        // The authenticated list includes this same raw output span. All writes
        // finish before C reads the ciphertext for authentication.
        let (authenticated, count) = frame.native(ffi::TC_bytes {
            data: output_buffer.data,
            length: needed,
        })?;
        let request = ffi::TC_PIV_SM_protect_request {
            plaintext: span(plaintext),
            ciphertext: output_buffer,
            authenticated: authenticated.as_ptr(),
            authenticated_count: count,
        };
        let mut written = 0;
        let mut tag = [0u8; 8];
        // SAFETY: all spans and outputs are live and disjoint except the
        // documented ciphertext span in the authenticated list.
        let result = unsafe {
            ffi::TC_PIV_SM_protect(
                self.lease.storage.state.as_mut_ptr(),
                &request,
                &mut written,
                buffer(&mut tag),
                workspace.0.as_mut_ptr(),
            )
        };
        status(result)?;
        let pending = Pending {
            session: self,
            tag,
            accepted: false,
        };
        Ok((output.get(..written).ok_or(Error::NativeFailure)?, pending))
    }
}

/// A protected command waiting for exactly one authenticated response.
#[must_use = "dropping a pending command closes the session"]
pub struct Pending<'a, 's> {
    session: &'a mut Session<'s>,
    tag: [u8; 8],
    accepted: bool,
}

impl Pending<'_, '_> {
    /// Message authentication code to send with the command ciphertext.
    pub fn tag(&self) -> &[u8; 8] {
        &self.tag
    }

    /// Verify and decrypt the response into caller-owned storage.
    ///
    /// Allocate at least `ciphertext.len()` bytes to cover any valid plaintext.
    /// Every error closes the session. Drop this guard if delivery is uncertain.
    pub fn unprotect<'out>(
        mut self,
        ciphertext: &[u8],
        tag: &[u8; 8],
        frame: Frame<'_>,
        output: &'out mut [u8],
        workspace: &mut Workspace,
    ) -> Result<&'out [u8], Error> {
        let (authenticated, count) = frame.native(span(ciphertext))?;
        let request = ffi::TC_PIV_SM_unprotect_request {
            ciphertext: span(ciphertext),
            tag: span(tag),
            authenticated: authenticated.as_ptr(),
            authenticated_count: count,
        };
        let mut written = 0;
        // SAFETY: output is writable and disjoint from the live input spans and session.
        status(unsafe {
            ffi::TC_PIV_SM_unprotect(
                self.session.lease.storage.state.as_mut_ptr(),
                &request,
                buffer(output),
                &mut written,
                workspace.0.as_mut_ptr(),
            )
        })?;
        let plaintext = output.get(..written).ok_or(Error::NativeFailure)?;
        self.accepted = true;
        Ok(plaintext)
    }
}

impl Drop for Pending<'_, '_> {
    fn drop(&mut self) {
        if !self.accepted {
            self.session.lease.storage.clear();
        }
    }
}
