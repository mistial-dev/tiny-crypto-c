// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv)]

#[cfg(tc_piv_objects)]
#[path = "support/piv_objects.rs"]
mod objects;

#[cfg(tc_capability = "piv-object-discovery-pin-reference")]
#[test]
fn pin_usage_chooses_global_only_when_enabled_and_preferred() {
    use tiny_crypto_rust::piv::{objects::PinUsage, PinReference};

    for (policy, preference, expected) in [
        (0x60, 0x20, PinReference::Global),
        (0x60, 0x10, PinReference::Application),
        (0x40, 0x00, PinReference::Application),
    ] {
        assert_eq!(PinUsage { policy, preference }.preferred_pin(), expected);
    }
}

#[cfg(any(tc_capability = "piv-application", tc_capability = "piv-select"))]
const PIV_PROPERTIES: &[u8] = b"\x61\x2a\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x50\x0aID-One PIV\xac\x06\x80\x01\x2e\x06\x01\x00\x7f\x66\x08\x02\x02\x03\xf8\x02\x02\x7f\xff";

#[cfg(tc_capability = "twic-application")]
const TWIC_PROPERTIES: &[u8] =
    b"\x61\x14\x4f\x0b\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x01\x03\x79\x05\x4f\x03\xa0\x00\x00";

#[cfg(tc_capability = "piv-application")]
#[test]
fn piv_properties_borrow_the_template() {
    use tiny_crypto_rust::{
        piv::{read_piv_application, CardProfile},
        Error,
    };
    let data = PIV_PROPERTIES.to_vec();
    let properties = read_piv_application(&data).unwrap();
    assert_eq!(properties.profile, CardProfile::Piv);
    assert_eq!(properties.aid.as_ptr(), data[4..].as_ptr());
    assert_eq!(properties.label.unwrap(), b"ID-One PIV");
    assert_eq!(properties.url, None);
    assert_eq!(properties.secure_messaging_suite, Some(0x2e));
    assert_eq!(properties.limits.command_bytes.unwrap().get(), 1016);
    assert_eq!(read_piv_application(&data[..10]), Err(Error::Invalid));
}

#[cfg(tc_capability = "twic-application")]
#[test]
fn twic_recognizes_both_profiles_and_requires_compatibility_for_unknown_subversion() {
    use tiny_crypto_rust::{
        piv::{read_twic_application, CardProfile, TwicCompatibility},
        Error,
    };
    let mut data = TWIC_PROPERTIES.to_vec();
    let strict = TwicCompatibility::Strict;
    assert_eq!(
        read_twic_application(&data, strict).unwrap().profile,
        CardProfile::TwicNexgen
    );
    data[14] = 4;
    for compatibility in [strict, TwicCompatibility::LegacyVersionOne] {
        let application = read_twic_application(&data, compatibility).unwrap();
        assert_eq!(application.profile, CardProfile::TwicNexgen);
        assert_eq!(application.version, [1, 4]);
    }
    data[14] = 1;
    assert_eq!(
        read_twic_application(&data, strict).unwrap().profile,
        CardProfile::TwicLegacy
    );
    data[14] = 7;
    assert_eq!(
        read_twic_application(&data, strict),
        Err(Error::Unsupported)
    );
    assert_eq!(
        read_twic_application(&data, TwicCompatibility::LegacyVersionOne)
            .unwrap()
            .profile,
        CardProfile::TwicLegacy,
    );
}

#[cfg(tc_capability = "piv-status")]
#[test]
fn piv_status_depends_on_command() {
    use tiny_crypto_rust::piv::{classify_piv_status, Command, StatusMeaning};
    assert_eq!(
        classify_piv_status(0x6a88, Command::GetData),
        StatusMeaning::ReferenceNotFound
    );
    assert_eq!(
        classify_piv_status(0x63c4, Command::Verify),
        StatusMeaning::VerificationFailed { retries: Some(4) }
    );
    assert_eq!(
        classify_piv_status(0x6300, Command::Verify),
        StatusMeaning::VerificationFailed { retries: None }
    );
    assert_eq!(
        classify_piv_status(0x63c4, Command::Select),
        StatusMeaning::Other
    );
}

#[cfg(tc_capability = "twic-status")]
#[test]
fn twic_get_data_distinguishes_missing_objects_and_references() {
    use tiny_crypto_rust::piv::{classify_twic_status, Command, StatusMeaning};
    assert_eq!(
        classify_twic_status(0x6a88, Command::GetData),
        StatusMeaning::NotFound
    );
    assert_eq!(
        classify_twic_status(0x6a88, Command::Verify),
        StatusMeaning::ReferenceNotFound
    );
}

#[cfg(tc_piv_link)]
mod transport {
    use std::num::NonZeroUsize;
    #[cfg(any(
        tc_capability = "piv-get-data",
        tc_capability = "piv-select",
        tc_capability = "twic-select",
        tc_capability = "piv-pin-verify"
    ))]
    use tiny_crypto_rust::piv::CardError;
    use tiny_crypto_rust::piv::{
        Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport, TransportError,
        SHORT_COMMAND_SCRATCH_BYTES,
    };

    #[cfg(any(
        tc_capability = "piv-select",
        tc_capability = "piv-get-data",
        tc_piv_verify
    ))]
    const PIV_SELECT: &[u8] =
        b"\x00\xa4\x04\x00\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x00";
    #[cfg(any(tc_capability = "piv-get-data", tc_piv_verify))]
    const PIV_SELECTED: &[u8] = b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00";
    #[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
    const TWIC_SELECT: &[u8] = b"\x00\xa4\x04\x00\x09\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x00";
    #[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
    const TWIC_SELECTED: &[u8] = b"\x61\x14\x4f\x0b\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x01\x03\x79\x05\x4f\x03\xa0\x00\x00\x90\x00";

    struct Script<'a> {
        steps: &'a [(&'a [u8], &'a [u8])],
        sent: usize,
        matched: bool,
    }

    impl Transport for Script<'_> {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            let step = self.steps.get(self.sent);
            self.sent += 1;
            if let Some(&(expected, data)) = step {
                if expected == command && response.len() >= data.len() {
                    response[..data.len()].copy_from_slice(data);
                    return Ok(data.len());
                }
            }
            self.matched = false;
            Err(TransportError)
        }
    }

    fn run(steps: &[(&[u8], &[u8])], exercise: impl FnOnce(&mut Link<'_, Script<'_>>)) {
        let mut script = Script {
            steps,
            sent: 0,
            matched: true,
        };
        let mut scratch = [0xee; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let options = LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            NonZeroUsize::new(16).unwrap(),
        );
        {
            let mut link = Link::new(&mut workspace, &mut script, &mut scratch, options).unwrap();
            exercise(&mut link);
        }
        assert!(script.matched);
        assert_eq!(script.sent, steps.len());
        assert_eq!(scratch, [0; SHORT_COMMAND_SCRATCH_BYTES]);
    }

    #[cfg(tc_capability = "piv-link-state")]
    #[test]
    fn reports_an_unselected_link_without_sending_commands() {
        run(&[], |link| {
            assert_eq!(link.last_status(), None);
            let info = link.info().unwrap();
            assert_eq!(info.interface, Interface::Contact);
            assert_eq!(info.selected, None);
            assert!(!info.pin_verified);
        });
    }

    #[cfg(tc_capability = "piv-select")]
    #[test]
    fn select_returns_borrowed_properties_and_exposes_card_status() {
        let mut selected = super::PIV_PROPERTIES.to_vec();
        selected.extend([0x90, 0]);
        run(
            &[(PIV_SELECT, &selected), (PIV_SELECT, b"\x6a\x82")],
            |link| {
                let mut response = [0xee; 128];
                assert_eq!(
                    link.select_piv(&mut response).unwrap().label.unwrap(),
                    b"ID-One PIV"
                );
                assert_eq!(
                    link.select_piv(&mut response),
                    Err(CardError::Status(0x6a82))
                );
                assert_eq!(response, [0; 128]);
            },
        );
    }

    #[cfg(tc_capability = "twic-select")]
    #[test]
    fn selects_twic_with_the_aid_prefix() {
        use tiny_crypto_rust::piv::{CardProfile, TwicCompatibility};
        run(
            &[(TWIC_SELECT, TWIC_SELECTED), (TWIC_SELECT, b"\x6a\x82")],
            |link| {
                let mut response = [0; 128];
                assert_eq!(
                    link.select_twic(TwicCompatibility::Strict, &mut response)
                        .unwrap()
                        .profile,
                    CardProfile::TwicNexgen
                );
                assert_eq!(
                    link.select_twic(TwicCompatibility::Strict, &mut response),
                    Err(CardError::Status(0x6a82))
                );
            },
        );
    }

    #[cfg(any(tc_capability = "piv-get-data", tc_piv_verify))]
    fn prepare_piv(link: &mut Link<'_, Script<'_>>, response: &mut [u8]) {
        #[cfg(tc_capability = "piv-select")]
        link.select_piv(response).unwrap();
        #[cfg(not(tc_capability = "piv-select"))]
        link.prepare_piv(response).unwrap();
    }

    #[cfg(tc_capability = "piv-get-data")]
    #[test]
    fn piv_get_data_follows_response_chaining_and_borrows_the_result() {
        use tiny_crypto_rust::piv::ObjectForm;
        let tag = b"\x5f\xc1\x02";
        let get = &b"\x00\xcb\x3f\xff\x05\x5c\x03\x5f\xc1\x02\x00"[..];
        run(
            &[
                (PIV_SELECT, PIV_SELECTED),
                (get, b"\x53\x03\x01\x61\x02"),
                (b"\x00\xc0\x00\x00\x02", b"\x02\x03\x90\x00"),
                (get, b"\x53\x00\x90\x00"),
            ],
            |link| {
                let mut response = [0; 128];
                assert_eq!(
                    link.get_piv_data(tag, &mut response),
                    Err(CardError::Refused)
                );
                prepare_piv(link, &mut response);
                let start = response.as_ptr();
                let object = link.get_piv_data(tag, &mut response).unwrap();
                assert_eq!(object.form, ObjectForm::Container);
                assert_eq!(object.encoded.as_ptr(), start);
                assert_eq!(object.value, [1, 2, 3]);
                assert!(link
                    .get_piv_data(tag, &mut response)
                    .unwrap()
                    .value
                    .is_empty());
            },
        );
    }

    #[cfg(tc_capability = "twic-get-data")]
    #[test]
    fn twic_get_data_strips_padding_and_preserves_no_data() {
        use tiny_crypto_rust::piv::{ObjectForm, TwicCompatibility};
        let tag = b"\xdf\xc1\x01";
        let get = &b"\x00\xcb\x3f\xff\x05\x5c\x03\xdf\xc1\x01\x00"[..];
        run(
            &[
                (TWIC_SELECT, TWIC_SELECTED),
                (get, b"\xdf\xc1\x01\x02\xaa\xbb\x00\xff\x62\x82"),
                (get, b"\x90\x00"),
            ],
            |link| {
                let mut response = [0; 128];
                #[cfg(tc_capability = "twic-select")]
                link.select_twic(TwicCompatibility::Strict, &mut response)
                    .unwrap();
                #[cfg(not(tc_capability = "twic-select"))]
                link.prepare_twic(TwicCompatibility::Strict, &mut response)
                    .unwrap();
                #[cfg(tc_capability = "piv-get-data")]
                assert_eq!(
                    link.get_piv_data(tag, &mut response),
                    Err(CardError::Refused)
                );
                let object = link.get_twic_data(tag, &mut response).unwrap();
                assert_eq!(object.form, ObjectForm::Template);
                assert_eq!(object.encoded, b"\xdf\xc1\x01\x02\xaa\xbb");
                assert_eq!(object.value, b"\xaa\xbb");
                assert_eq!(object.status_word, 0x6282);
                assert_eq!(
                    link.get_twic_data(tag, &mut response).unwrap().form,
                    ObjectForm::NoData
                );
            },
        );
    }

    #[cfg(tc_capability = "piv-verify-status")]
    #[test]
    fn queries_pin_and_pairing_code_without_submitting_data() {
        use tiny_crypto_rust::piv::{PinReference, Reference, Verification};
        run(
            &[
                (PIV_SELECT, PIV_SELECTED),
                (b"\x00\x20\x00\x80", b"\x63\xc4"),
                (b"\x00\x20\x00\x98", b"\x63\x00"),
            ],
            |link| {
                prepare_piv(link, &mut [0; 128]);
                assert_eq!(
                    link.verify_status(Reference::Pin(PinReference::Application)),
                    Ok(Verification::Unverified { retries: Some(4) })
                );
                assert_eq!(
                    link.verify_status(Reference::PairingCode),
                    Ok(Verification::Unverified { retries: None })
                );
            },
        );
    }

    #[cfg(tc_capability = "piv-pin-verify")]
    #[test]
    fn pin_floor_prevents_submission_and_success_submits_once() {
        use tiny_crypto_rust::piv::{PinReference, PinVerification};
        let query = &b"\x00\x20\x00\x80"[..];
        run(
            &[
                (PIV_SELECT, PIV_SELECTED),
                (query, b"\x63\xc1"),
                (query, b"\x63\xc3"),
                (b"\x00\x20\x00\x80\x08123456\xff\xff", b"\x90\x00"),
                (query, b"\x90\x00"),
            ],
            |link| {
                prepare_piv(link, &mut [0; 128]);
                let reference = PinReference::Application;
                assert_eq!(
                    link.verify_pin(reference, b"123456", 2),
                    Err(CardError::Refused)
                );
                assert_eq!(
                    link.verify_pin(reference, b"123456", 2),
                    Ok(PinVerification::Submitted)
                );
                assert_eq!(
                    link.verify_pin(reference, b"123456", 2),
                    Ok(PinVerification::AlreadyVerified)
                );
            },
        );
    }
}
