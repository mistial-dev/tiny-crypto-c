// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardError, DataObject, Link, ObjectForm, Transport};
use crate::{
    piv::security_authentication::{AuthenticatedSecurity, DataPart, DigestCheck},
    tlv::Frames,
    x509::SignatureBudget,
    Error,
};
use tiny_crypto_c_sys as sys;

pub(super) struct ReadError {
    pub(super) container: u16,
    pub(super) error: CardError,
}

pub(super) struct DigestError {
    pub(super) container: u16,
    pub(super) error: Error,
}

impl<T: Transport> Link<'_, T> {
    /// Retain an exact response from this link for a required credential object.
    pub(super) fn read_credential_object<'input>(
        &mut self,
        application: sys::TC_PIV_application_id,
        tag: &[u8],
        container: u16,
        expected_form: ObjectForm,
        buffer: &'input mut [u8],
    ) -> Result<DataObject<'input>, ReadError> {
        let object = self
            .get_data(application, tag, buffer)
            .map_err(|error| ReadError { container, error })?;
        if object.form != expected_form || object.value.is_empty() {
            return Err(ReadError {
                container,
                error: Error::Invalid.into(),
            });
        }
        Ok(object)
    }
}

/// Require an authenticated digest for these exact application value bytes.
pub(super) fn match_digest(
    security: &AuthenticatedSecurity<'_, '_>,
    container: u16,
    value: &[u8],
    budget: &mut SignatureBudget,
) -> Result<(), DigestError> {
    let result = security.check_digest(
        container,
        &[DataPart::new(value)],
        &mut Frames::<4>::new(),
        budget,
    );
    require_digest_match(container, result)
}

#[cfg(tc_capability = "piv-federal-authenticate")]
pub(super) fn match_mapped_digest(
    security: &AuthenticatedSecurity<'_, '_>,
    entry: crate::piv::objects::security::MappingEntry,
    value: &[u8],
    budget: &mut SignatureBudget,
) -> Result<(), DigestError> {
    let result = security.check_mapped_group(
        entry.group,
        &[DataPart::new(value)],
        &mut Frames::<4>::new(),
        budget,
    );
    require_digest_match(entry.container_id, result)
}

fn require_digest_match(
    container: u16,
    result: Result<DigestCheck, Error>,
) -> Result<(), DigestError> {
    match result {
        Ok(DigestCheck::Match) => Ok(()),
        Ok(DigestCheck::Mismatch | DigestCheck::Unmapped) => Err(DigestError {
            container,
            error: Error::Invalid,
        }),
        Err(error) => Err(DigestError { container, error }),
    }
}

/// Find the one nonempty BC element and check the application's allowed trailer.
#[cfg(any(tc_federal_biometric, tc_twic_live_biometric))]
pub(super) fn biometric_value<'input>(
    value: &'input [u8],
    limits: crate::tlv::Limits,
    optional_trailer: &[u8],
) -> Result<&'input [u8], Error> {
    let element = crate::tlv::Iso7816::read(value, limits)?;
    let trailer = &value[element.encoded().len()..];
    if element.header().tag() != [0xbc]
        || (!trailer.is_empty() && trailer != optional_trailer)
        || element.value().is_empty()
    {
        return Err(Error::Invalid);
    }
    Ok(element.value())
}
