// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_card_report)]

#[cfg(all(
    tc_piv_certificate_identity,
    tc_capability = "piv-object-chuid",
    tc_capability = "piv-object-chuid-legacy"
))]
#[test]
fn chuid_rules_follow_application_and_credential() {
    use tiny_crypto_rust::piv::{
        certificate_profile::Profile,
        objects::{ChuidApplication as App, ChuidProfile as Chuid},
    };

    for profile in [Profile::Piv, Profile::PivI, Profile::Civ] {
        for rules in [Chuid::Piv, Chuid::PivSp80073_4] {
            assert_eq!(Chuid::for_card(App::Piv, profile, rules), Ok(rules));
            assert_eq!(
                Chuid::for_card(App::Twic, profile, rules),
                Err(tiny_crypto_rust::Error::Argument)
            );
        }
    }
    #[cfg(all(
        tc_capability = "twic-certificate-profile",
        tc_capability = "twic-object-chuid-signed",
        tc_capability = "twic-application"
    ))]
    for profile in [Profile::TwicLegacy, Profile::TwicNexgen] {
        assert_eq!(
            Chuid::for_card(App::Piv, profile, Chuid::Piv),
            Ok(Chuid::PivSp80073_4)
        );
        assert_eq!(
            Chuid::for_card(App::Twic, profile, Chuid::Piv),
            Ok(Chuid::TwicSigned)
        );
        assert_eq!(
            Chuid::for_card(App::Twic, profile, Chuid::TwicSigned),
            Err(tiny_crypto_rust::Error::Argument)
        );
    }
}

#[cfg(all(
    tc_capability = "twic-certificate-profile",
    tc_capability = "twic-application",
    tc_capability = "piv-object-chuid",
    not(tc_capability = "twic-object-chuid-signed")
))]
#[test]
fn missing_signed_reader_cannot_select_another_chuid_profile() {
    use tiny_crypto_rust::piv::{
        certificate_profile::Profile,
        objects::{ChuidApplication, ChuidProfile},
    };
    assert_eq!(
        ChuidProfile::for_card(
            ChuidApplication::Twic,
            Profile::TwicNexgen,
            ChuidProfile::Piv
        ),
        Err(tiny_crypto_rust::Error::Unsupported)
    );
}
