// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_catalog)]

use tiny_crypto_c_sys as ffi;
use tiny_crypto_rust::piv::catalog::{Access, Catalog, ObjectKind, Requirement};

#[test]
fn only_selected_tables_are_present() {
    use ffi::{
        TC_PIV_application_id_TC_PIV_APPLICATION_PIV as PIV,
        TC_PIV_application_id_TC_PIV_APPLICATION_TWIC as TWIC,
        TC_PIV_card_profile_TC_CIV_CARD as CIV, TC_PIV_card_profile_TC_PIVI_CARD as PIVI,
        TC_PIV_card_profile_TC_PIV_CARD as PIV_CARD,
        TC_PIV_card_profile_TC_TWIC_LEGACY_CARD as LEGACY,
        TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD as NEXGEN,
    };

    let piv = if cfg!(tc_capability = "piv-catalog") {
        36
    } else {
        0
    };
    let legacy = if cfg!(tc_capability = "twic-catalog-legacy") {
        5
    } else {
        0
    };
    let nexgen = if cfg!(tc_capability = "twic-catalog-nexgen") {
        12
    } else {
        0
    };
    for (application, profile, count) in [
        (PIV, PIV_CARD, piv),
        (PIV, PIVI, piv),
        (PIV, CIV, piv),
        (PIV, LEGACY, 0),
        (PIV, NEXGEN, 0),
        (TWIC, LEGACY, legacy),
        (TWIC, NEXGEN, nexgen),
    ] {
        // SAFETY: both selectors are declared native enum constants.
        assert_eq!(
            unsafe { ffi::TC_PIV_catalog_count(application, profile) },
            count
        );
    }
}

#[cfg(tc_capability = "piv-catalog")]
#[test]
fn piv_tags_and_access_rules() {
    let catalog = Catalog::Piv;
    assert!(!catalog.is_empty());
    assert_eq!(catalog.entries().count(), 36);
    assert_eq!(catalog.get(0).unwrap().tag(), &[0x5f, 0xc1, 0x07]);
    assert_eq!(catalog.get(usize::MAX), None);
    assert_eq!(catalog.find(&[]), None);

    let pairing = catalog.find(&[0x5f, 0xc1, 0x23]).unwrap();
    assert_eq!(pairing.kind, ObjectKind::PairingCode);
    assert_eq!(pairing.contact, Access::PinOrOcc);
    assert_eq!(pairing.contactless, Access::VciAndPinOrOcc);
    assert_eq!(pairing.requirement, Requirement::Optional);
    assert_eq!(pairing.container_id, 0x1018);
    assert!(pairing.secret);

    let card_auth = catalog.find(&[0x5f, 0xc1, 0x01]).unwrap();
    assert_eq!(card_auth.key_reference.unwrap().get(), 0x9e);
    assert_eq!(catalog.find(&[0x7e]).unwrap().kind, ObjectKind::Discovery);
    for (index, entry) in catalog.entries().enumerate() {
        assert_eq!(catalog.get(index), Some(entry));
        assert_eq!(catalog.find(entry.tag()), Some(entry));
    }
}

#[cfg(tc_capability = "twic-catalog-legacy")]
#[test]
fn legacy_objects_include_a_contact_only_privacy_key() {
    let catalog = Catalog::TwicLegacy;
    assert_eq!(catalog.entries().count(), 5);
    let key = catalog.find(&[0xdf, 0xc1, 0x01]).unwrap();
    assert_eq!(key.kind, ObjectKind::TwicPrivacyKey);
    assert_eq!(key.contact, Access::Always);
    assert_eq!(key.contactless, Access::Never);
    assert_eq!(key.requirement, Requirement::Mandatory);
    assert!(key.secret);
    assert_eq!(catalog.find(&[0x7e]), None);
}

#[cfg(tc_capability = "twic-catalog-nexgen")]
#[test]
fn nexgen_objects_include_discovery_and_optional_personal_data() {
    let catalog = Catalog::TwicNexgen;
    assert_eq!(catalog.entries().count(), 12);
    let discovery = catalog.find(&[0x7e]).unwrap();
    assert_eq!(discovery.kind, ObjectKind::Discovery);
    assert_eq!(discovery.contactless, Access::Always);
    let personal = catalog.find(&[0xdf, 0xc0, 0x01]).unwrap();
    assert_eq!(personal.kind, ObjectKind::TwicPersonal);
    assert_eq!(personal.requirement, Requirement::Optional);
}
