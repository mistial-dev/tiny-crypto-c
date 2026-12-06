// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "key-challenge-ecdsa")]

use tiny_crypto_rust::{
    x509::{
        challenge::{WorkBudget, Workspace},
        AlgorithmIdentifier, DigestSignature, NamedCurve, PublicKey, PublicKeyKind,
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
fn challenge_consumes_one_response_and_reuses_scratch() {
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
