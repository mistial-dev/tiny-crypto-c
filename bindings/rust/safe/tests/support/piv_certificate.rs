// SPDX-License-Identifier: GPL-2.0-or-later

use super::vector;
use tiny_crypto_rust::piv::objects::certificate;
#[cfg(any(
    tc_capability = "piv-object-certificate-slot-read",
    tc_capability = "twic-object-certificate-read",
    tc_capability = "piv-object-certificate-sm-signer-decode"
))]
use tiny_crypto_rust::Error;

#[cfg(any(
    tc_capability = "piv-object-certificate-slot-read",
    tc_capability = "piv-object-certificate-slot-decode"
))]
const SLOT: &str = "piv/sd33/card02/card_auth_cert_5FC101.bin";

#[cfg(any(
    tc_capability = "piv-object-certificate-sm-signer-read",
    tc_capability = "piv-object-certificate-sm-signer-decode"
))]
const SM_COMPRESSED: &str = "piv/vci_trust_anchors/card-2-direct/smcs-5fc122.bin";

#[cfg(any(
    tc_capability = "twic-object-certificate-read",
    tc_capability = "twic-object-certificate-decode"
))]
const TWIC: &str = "twic/synthetic/nexgen/card-auth-cert.bin";

#[cfg(tc_capability = "piv-object-certificate-slot-read")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn slot_container_borrows_its_encoded_certificate_and_enforces_the_limit() {
    use certificate::{read, EncodedCertificate, ReadProfile, RECOMMENDED_ENCODED_BYTES};

    let input = vector(SLOT);
    let parsed = read(&input, ReadProfile::PivSlot, RECOMMENDED_ENCODED_BYTES).unwrap();
    let EncodedCertificate::Plain(plain) = parsed.certificate else {
        panic!("expected plain certificate");
    };
    assert_eq!(plain, &input[8..1633]);
    assert_eq!(plain.as_ptr(), input[8..].as_ptr());
    assert_eq!(parsed.metadata.intermediate_cvc, None);
    assert_eq!(parsed.metadata.mscuid, None);
    let short = core::num::NonZeroUsize::new(plain.len() - 1).unwrap();
    assert_eq!(read(&input, ReadProfile::PivSlot, short), Err(Error::Limit));
    assert_eq!(
        read(
            &input[..input.len() - 1],
            ReadProfile::PivSlot,
            RECOMMENDED_ENCODED_BYTES
        ),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "piv-object-certificate-sm-signer-read")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn sm_signer_preserves_the_intermediate_cvc_and_reports_gzip() {
    use certificate::{read, EncodedCertificate, ReadProfile, RECOMMENDED_ENCODED_BYTES};

    let input = vector("piv/vci_trust_anchors/card-3-intermediate/smcs-5fc122.bin");
    let parsed = read(&input, ReadProfile::PivSmSigner, RECOMMENDED_ENCODED_BYTES).unwrap();
    let cvc = parsed.metadata.intermediate_cvc.unwrap();
    assert_eq!(cvc, &input[1213..1612]);
    assert_eq!(cvc.as_ptr(), input[1213..].as_ptr());
    assert!(parsed.metadata.mscuid.is_none());

    let compressed = vector(SM_COMPRESSED);
    let parsed = read(
        &compressed,
        ReadProfile::PivSmSigner,
        RECOMMENDED_ENCODED_BYTES,
    )
    .unwrap();
    assert_eq!(
        parsed.certificate,
        EncodedCertificate::Gzip(&compressed[8..830])
    );
}

#[cfg(tc_capability = "twic-object-certificate-read")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn twic_container_accepts_both_documented_endings() {
    use certificate::{read, EncodedCertificate, ReadProfile, RECOMMENDED_ENCODED_BYTES};

    let mut input = vector(TWIC);
    let parsed = read(&input, ReadProfile::Twic, RECOMMENDED_ENCODED_BYTES).unwrap();
    assert_eq!(
        parsed.certificate,
        EncodedCertificate::Plain(&input[8..1028])
    );
    assert_eq!(parsed.metadata.mscuid, None);
    // TWIC Part 2 v5 §4.7.1 lists 70 and 71. The NEXGEN fixture adds FE.
    input.truncate(input.len() - 2);
    let body_length = u16::try_from(input.len() - 4).unwrap();
    input[2..4].copy_from_slice(&body_length.to_be_bytes());
    assert!(read(&input, ReadProfile::Twic, RECOMMENDED_ENCODED_BYTES).is_ok());
    input[1028] = 0x72;
    assert_eq!(
        read(&input, ReadProfile::Twic, RECOMMENDED_ENCODED_BYTES),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "piv-object-certificate-slot-decode")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn plain_slot_decode_borrows_the_input_and_keeps_the_output() {
    use certificate::{decode, DecodeProfile, Der, RECOMMENDED_ENCODED_BYTES};
    use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

    let input = vector(SLOT);
    let mut output = [0xa5; 8];
    let mut work = WorkBudget::new(0);
    let parsed = decode(
        &input,
        DecodeProfile::PivSlot,
        RECOMMENDED_ENCODED_BYTES,
        &mut Workspace::new(),
        &mut work,
        &mut output,
    )
    .unwrap();
    let Der::Borrowed(der) = parsed.certificate else {
        panic!("expected borrowed DER");
    };
    assert_eq!(der, &input[8..1633]);
    assert_eq!(der.as_ptr(), input[8..].as_ptr());
    assert_eq!(work.remaining(), 0);
    assert_eq!(output, [0xa5; 8]);
}

#[cfg(tc_capability = "piv-object-certificate-sm-signer-decode")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn compressed_sm_signer_uses_caller_output_and_clears_it_on_failure() {
    use certificate::{decode, DecodeProfile, Der, RECOMMENDED_ENCODED_BYTES};
    use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

    let mut input = vector(SM_COMPRESSED);
    let expected = vector("piv/vci_trust_anchors/card-2-direct/content-signing-certificate.der");
    let mut output = vec![0xa5; expected.len()];
    let output_ptr = output.as_ptr();
    let mut workspace = Workspace::new();
    let mut work = WorkBudget::new(1_000_000);
    let parsed = decode(
        &input,
        DecodeProfile::PivSmSigner,
        RECOMMENDED_ENCODED_BYTES,
        &mut workspace,
        &mut work,
        &mut output,
    )
    .unwrap();
    let Der::Decompressed(der) = parsed.certificate else {
        panic!("expected decompressed DER");
    };
    assert_eq!(der, expected);
    assert_eq!(der.as_ptr(), output_ptr);
    assert!(work.remaining() < 1_000_000);

    output.fill(0xa5);
    let short = output.len() - 1;
    assert_eq!(
        decode(
            &input,
            DecodeProfile::PivSmSigner,
            RECOMMENDED_ENCODED_BYTES,
            &mut workspace,
            &mut WorkBudget::new(1_000_000),
            &mut output[..short],
        ),
        Err(Error::Limit)
    );
    assert!(output[..short].iter().all(|&byte| byte == 0));
    assert_eq!(output[short], 0xa5);

    output.fill(0xa5);
    assert_eq!(
        decode(
            &input,
            DecodeProfile::PivSmSigner,
            RECOMMENDED_ENCODED_BYTES,
            &mut workspace,
            &mut WorkBudget::new(0),
            &mut output,
        ),
        Err(Error::Limit)
    );
    assert!(output.iter().all(|&byte| byte == 0));

    let crc = input.len() - 5 - 8;
    input[crc] ^= 1;
    output.fill(0xa5);
    assert_eq!(
        decode(
            &input,
            DecodeProfile::PivSmSigner,
            RECOMMENDED_ENCODED_BYTES,
            &mut workspace,
            &mut WorkBudget::new(1_000_000),
            &mut output,
        ),
        Err(Error::Invalid)
    );
    assert!(output.iter().all(|&byte| byte == 0));
}

#[cfg(tc_capability = "twic-object-certificate-decode")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn twic_decode_accepts_plain_der_with_empty_output() {
    use certificate::{decode, DecodeProfile, RECOMMENDED_ENCODED_BYTES};
    use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

    let input = vector(TWIC);
    let parsed = decode(
        &input,
        DecodeProfile::Twic,
        RECOMMENDED_ENCODED_BYTES,
        &mut Workspace::new(),
        &mut WorkBudget::new(0),
        &mut [],
    )
    .unwrap();
    assert_eq!(parsed.certificate.as_ref(), &input[8..1028]);
}
