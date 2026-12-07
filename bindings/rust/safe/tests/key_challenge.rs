// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_key_challenge)]

use tiny_crypto_rust::{
    x509::{
        challenge::{WorkBudget, Workspace},
        AlgorithmIdentifier, PublicKey, PublicKeyKind,
    },
    DigestAlgorithm, Entropy, EntropyError, Error,
};

struct FixedEntropy {
    next: u8,
    calls: usize,
    fail: bool,
}

impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(EntropyError);
        }
        output.fill(self.next);
        self.next += 1;
        Ok(())
    }
}

#[test]
#[cfg(tc_capability = "key-challenge-ecdsa")]
fn challenge_consumes_one_response_and_reuses_scratch() {
    use tiny_crypto_rust::x509::{DigestSignature, NamedCurve};
    let encoding = [4; 65];
    // The test's verifier checks the adapter contract. A provider handles point
    // validation and signature mathematics in production.
    let key = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\xce\x3d\x02\x01",
            parameters: Some(b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"),
        },
        kind: PublicKeyKind::Ec {
            curve: Some(NamedCurve::P256),
            curve_oid: b"\x2a\x86\x48\xce\x3d\x03\x01\x07",
        },
        encoded_key: &encoding,
        bits: core::num::NonZeroU32::new(256),
    };
    let mut workspace = Workspace::new();
    let mut entropy = FixedEntropy {
        next: 1,
        calls: 0,
        fail: false,
    };
    let hash = DigestAlgorithm::Sha256;
    let mut work = WorkBudget::new(31);
    assert_eq!(
        workspace.prepare(key, hash, &mut entropy, &mut work).err(),
        Some(Error::Limit)
    );
    assert_eq!(entropy.calls, 0);
    assert_eq!(work.remaining(), 31);

    let mut work = WorkBudget::new(1024);
    entropy.fail = true;
    assert_eq!(
        workspace.prepare(key, hash, &mut entropy, &mut work).err(),
        Some(Error::Entropy)
    );
    assert_eq!(work.remaining(), 1024 - 32);
    entropy.fail = false;
    let pending = workspace
        .prepare(key, hash, &mut entropy, &mut work)
        .unwrap();
    assert_eq!(pending.digest(), &[1; 32]);
    drop(pending);

    let pending = workspace
        .prepare(key, hash, &mut entropy, &mut work)
        .unwrap();
    assert_eq!(pending.digest(), &[2; 32]);
    let mut supplied_expected_inputs = false;
    assert_eq!(
        pending.verify(b"signature", &mut work, |message, issuer, budget| {
            supplied_expected_inputs = message.digest == [2; 32]
                && message.signature == b"signature"
                && message.algorithm == (DigestSignature::Ecdsa { hash })
                && *issuer == key;
            budget.charge(1)?;
            Err(Error::Invalid)
        }),
        Err(Error::Invalid)
    );
    assert!(supplied_expected_inputs);
    let pending = workspace
        .prepare(key, hash, &mut entropy, &mut work)
        .unwrap();
    assert_eq!(pending.digest(), &[3; 32]);
    assert_eq!(
        pending.verify(b"signature", &mut work, |_, _, _| Ok(())),
        Ok(())
    );
    assert_eq!(entropy.calls, 4);
}

#[cfg(any(
    tc_capability = "key-challenge-rsa-pkcs1v15",
    tc_capability = "key-challenge-rsa-pss"
))]
fn rsa_fixture_key(modulus: &[u8; 256]) -> PublicKey<'_> {
    PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus,
            exponent: &[1, 0, 1],
            pss_only: false,
        },
        encoded_key: modulus,
        bits: core::num::NonZeroU32::new(2048),
    }
}

#[cfg(tc_capability = "key-challenge-rsa-pkcs1v15")]
#[test]
fn pkcs1_challenge_uses_the_selected_encoding() {
    let modulus = [0x91; 256];
    let mut workspace = Workspace::new();
    let mut entropy = FixedEntropy {
        next: 0x42,
        calls: 0,
        fail: false,
    };
    let mut work = WorkBudget::new(100_000);
    let result = workspace.prepare_pkcs1v15(
        rsa_fixture_key(&modulus),
        DigestAlgorithm::Sha256,
        &mut entropy,
        &mut work,
    );
    if cfg!(tc_capability = "rsa2048-pkcs1v15-encode-sha256") {
        let challenge = result.unwrap();
        let input = challenge.input();
        assert_eq!(input.len(), modulus.len());
        assert_eq!(&input[..2], &[0, 1]);
        assert_eq!(
            &input[204..224],
            b"\x00\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
        );
        assert!(input[2..204].iter().all(|&byte| byte == 0xff));
        assert_eq!(challenge.digest(), &[0x42; 32]);
        assert_eq!(&input[224..], challenge.digest());
        assert_eq!(entropy.calls, 1);
    } else {
        assert_eq!(result.err(), Some(Error::Unsupported));
        assert_eq!(entropy.calls, 0);
        assert_eq!(work.remaining(), 100_000);
    }
}

#[cfg(tc_capability = "key-challenge-rsa-pss")]
#[test]
fn pss_challenge_uses_the_selected_hash_pair() {
    let modulus = [0x91; 256];
    let mut workspace = Workspace::new();
    let mut entropy = FixedEntropy {
        next: 0x42,
        calls: 0,
        fail: false,
    };
    let mut work = WorkBudget::new(100_000);
    let result = workspace.prepare_pss(
        rsa_fixture_key(&modulus),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
        32,
        &mut entropy,
        &mut work,
    );
    #[cfg(tc_rsa_encode_pss)]
    let selected = {
        use tiny_crypto_c_sys as sys;
        let options = sys::TC_RSA_pss_options {
            hash: sys::TC_hash_algorithm_TC_HASH_SHA256,
            mgf_hash: sys::TC_hash_algorithm_TC_HASH_SHA256,
            salt_length: 32,
        };
        // The sizing function identifies the exact native width and hash pair.
        unsafe { sys::TC_RSA_encode_pss_work(&options, modulus.len()) != 0 }
    };
    #[cfg(not(tc_rsa_encode_pss))]
    let selected = false;
    if selected {
        let challenge = result.unwrap();
        assert_eq!(challenge.input().len(), modulus.len());
        assert_eq!(challenge.input().last(), Some(&0xbc));
        assert_eq!(challenge.input()[0] >> 7, 0);
        assert_eq!(challenge.digest(), &[0x42; 32]);
        assert_eq!(entropy.calls, 2);
    } else {
        assert_eq!(result.err(), Some(Error::Unsupported));
        assert_eq!(entropy.calls, 0);
        assert_eq!(work.remaining(), 100_000);
    }
}
