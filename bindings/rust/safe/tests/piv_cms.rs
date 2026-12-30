// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_cms)]

use tiny_crypto_rust::{
    cms::VerificationPolicy,
    tlv::{Frames, Limits},
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
    max_elements: 256,
    max_depth: 24,
};

#[cfg(tc_capability = "piv-cms-chuid")]
#[test]
fn links_chuid_reader_without_a_signature_or_hash_engine() {
    use tiny_crypto_rust::piv::signed_objects::ChuidCms;

    assert!(ChuidCms::read(
        &[],
        VerificationPolicy::default(),
        LIMITS,
        &mut Frames::<24>::new(),
        &mut tiny_crypto_rust::WorkBudget::new(100_000)
    )
    .is_err());
}

#[cfg(tc_capability = "piv-cms-security")]
#[test]
fn links_security_reader_without_a_signature_or_hash_engine() {
    use tiny_crypto_rust::piv::signed_objects::SecurityCms;

    assert!(SecurityCms::read(
        &[],
        VerificationPolicy::default(),
        LIMITS,
        &mut Frames::<24>::new(),
        &mut tiny_crypto_rust::WorkBudget::new(100_000)
    )
    .is_err());
}

#[cfg(tc_capability = "piv-cms-biometric")]
#[test]
fn links_biometric_reader_without_a_signature_or_hash_engine() {
    use tiny_crypto_rust::piv::signed_objects::{BiometricCms, BiometricSignature};

    assert!(BiometricCms::read(
        &[],
        BiometricSignature::Standard,
        VerificationPolicy::default(),
        LIMITS,
        &mut Frames::<24>::new(),
        &mut tiny_crypto_rust::WorkBudget::new(100_000),
    )
    .is_err());
}

#[cfg(all(
    tc_capability = "piv-cms-chuid",
    tc_capability = "piv-cms-security",
    tc_capability = "piv-cms-twic-oids",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "twic-object-chuid-unsigned",
    tc_capability = "piv-object-security"
))]
#[test]
#[ignore = "requires the checked-out synthetic TWIC chain"]
fn checks_signed_chuid_and_attached_security_profiles() {
    use std::{fs, path::PathBuf};
    use tiny_crypto_rust::{
        cms::AttributeOids,
        piv::{
            objects::{ChuidProfile, ContainerEncoding},
            signed_objects::{ChuidCms, ChuidEnvelope, SecurityCms, SecurityEnvelope},
        },
        Error,
    };

    const CHUID_TYPE: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x01";
    let vectors = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = PathBuf::from(vectors).join("twic/synthetic/nexgen");
    let read = |file| fs::read(directory.join(file)).unwrap();
    let signed = read("signed-chuid.bin");
    let unsigned = read("unsigned-chuid.bin");
    let signer = read("signer.der");
    let security = read("piv-security.bin");
    let mut policy = VerificationPolicy::default();
    policy.attributes.oids = AttributeOids::PivTwic;
    let mut frames = Frames::<24>::new();
    let mut work = tiny_crypto_rust::WorkBudget::new(100_000);
    let chuid = ChuidEnvelope::read(
        &signed,
        ContainerEncoding::Container,
        ChuidProfile::TwicSigned,
        policy,
        LIMITS,
        &mut frames,
        &mut work,
    )
    .unwrap();
    let security = SecurityEnvelope::read(
        &security,
        ContainerEncoding::Container,
        policy,
        LIMITS,
        &mut frames,
        &mut work,
    )
    .unwrap();
    assert!(core::ptr::eq(chuid.encoded(), signed.as_slice()));
    assert_eq!(chuid.profile(), ChuidProfile::TwicSigned);
    assert_eq!(chuid.cms().content_type_oid(), CHUID_TYPE);
    assert_eq!(chuid.cms().signer_certificate(), signer);
    assert_eq!(
        chuid.chuid().signature.unwrap().signed_content,
        chuid.signed_content()
    );
    assert!(core::ptr::eq(
        security.cms().encoded(),
        security.object().cms
    ));
    assert_eq!(security.cms().content_octets()[0], 0x04);
    assert_eq!(
        ChuidCms::read(
            security.cms().encoded(),
            policy,
            LIMITS,
            &mut frames,
            &mut work
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        SecurityCms::read(
            chuid.cms().encoded(),
            policy,
            LIMITS,
            &mut frames,
            &mut work
        ),
        Err(Error::Invalid)
    );
    assert!(matches!(
        ChuidEnvelope::read(
            &unsigned,
            ContainerEncoding::Container,
            ChuidProfile::TwicUnsigned,
            policy,
            LIMITS,
            &mut frames,
            &mut work,
        ),
        Err(Error::Invalid)
    ));
    assert_eq!(
        SecurityCms::read(
            security.cms().encoded(),
            policy,
            LIMITS,
            &mut frames,
            &mut tiny_crypto_rust::WorkBudget::new(0)
        ),
        Err(Error::Limit)
    );
}
