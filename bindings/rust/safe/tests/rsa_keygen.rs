// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_keygen)]

use tiny_crypto_rust::rsa::{Entropy, EntropyError, GenerationLimits, Progress, WorkBudget};

/// Deterministic byte stream for repeatable tests. Never use it for real keys.
struct TestEntropy(u64);

impl Entropy for TestEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
        Ok(())
    }
}

const LIMITS: GenerationLimits = GenerationLimits {
    candidate_attempts: 65_536,
    random_requests: 65_536,
};

#[test]
fn modulus_selection() {
    use tiny_crypto_c_sys as sys;

    let profiles = [
        (
            1024,
            cfg!(tc_capability = "rsa1024-keygen"),
            cfg!(tc_rsa_pss_public = "1024"),
        ),
        (
            2048,
            cfg!(tc_capability = "rsa2048-keygen"),
            cfg!(tc_rsa_pss_public = "2048"),
        ),
        (
            3072,
            cfg!(tc_capability = "rsa3072-keygen"),
            cfg!(tc_rsa_pss_public = "3072"),
        ),
        (
            4096,
            cfg!(tc_capability = "rsa4096-keygen"),
            cfg!(tc_rsa_pss_public = "4096"),
        ),
    ];
    for (width, keygen_enabled, pss_verify_enabled) in profiles {
        // Sizing queries do not read storage or retain a pointer.
        let words = unsafe {
            sys::TC_RSA_workspace_words(sys::TC_RSA_operation_TC_RSA_OPERATION_KEYGEN, width)
        };
        let work = unsafe { sys::TC_RSA_keygen_step_work(width) };
        assert_eq!(words != 0, keygen_enabled, "RSA-{width} workspace");
        assert_eq!(work != 0, keygen_enabled, "RSA-{width} work");
        // v1.5 verification has its own width and digest checks in rsa_v15_verify.rs.
        if !cfg!(tc_rsa_verify_v15) {
            let verify_words = unsafe {
                sys::TC_RSA_workspace_words(sys::TC_RSA_operation_TC_RSA_OPERATION_VERIFY, width)
            };
            assert_eq!(
                verify_words != 0,
                pss_verify_enabled,
                "RSA-{width} verification workspace"
            );
        }
    }
}
fn multiply(p: &[u8], q: &[u8]) -> Vec<u8> {
    let mut digits = vec![0u32; p.len() + q.len()];
    for (i, &a) in p.iter().rev().enumerate() {
        for (j, &b) in q.iter().rev().enumerate() {
            digits[i + j] += u32::from(a) * u32::from(b);
        }
    }
    for i in 0..digits.len() - 1 {
        digits[i + 1] += digits[i] >> 8;
    }
    digits.iter().rev().map(|digit| *digit as u8).collect()
}

macro_rules! keygen_test {
    ($(#[$attribute:meta])* $feature:literal, $case:ident, $modulus:ident) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        $(#[$attribute])*
        fn $case() {
            use tiny_crypto_rust::rsa::$modulus as rsa;
            let mut entropy = TestEntropy(0x47454e4552415445);
            let mut storage = rsa::KeyParts::new();
            let mut scratch = vec![0; rsa::workspace_words()];
            let mut generation = rsa::generate(&mut storage, &mut scratch, LIMITS).unwrap();
            let mut work = WorkBudget::new(0);
            assert_eq!(
                generation.step(&mut entropy, &mut work),
                Ok(Progress::Pending)
            );
            let mut work = WorkBudget::new(rsa::minimum_step_work());
            assert_eq!(
                generation.step_until(&mut entropy, &mut work, || true),
                Ok(Progress::Cancelled)
            );
            assert!(generation.finish().is_err());

            let mut generation = rsa::generate(&mut storage, &mut scratch, LIMITS).unwrap();
            for _ in 0..10_000 {
                let mut work = WorkBudget::new(200_000);
                if generation.step(&mut entropy, &mut work).unwrap() == Progress::Complete {
                    let result = generation.finish().unwrap();
                    let (n, e) = result.public_components();
                    let (d, p, q) = result.private_components();
                    assert_eq!(e, &[1, 0, 1]);
                    assert_ne!(d.as_slice(), vec![0; d.len()]);
                    assert_ne!(p, q);
                    assert_eq!(n.as_slice(), multiply(p, q));
                    assert!(scratch.iter().all(|&word| word == 0));
                    return;
                }
            }
            panic!("generation exceeded the test work allowance");
        }
    };
}

keygen_test!("rsa1024-keygen", generate_1024, rsa1024);
keygen_test!("rsa2048-keygen", generate_2048, rsa2048);
keygen_test!("rsa3072-keygen", generate_3072, rsa3072);
keygen_test!(
    #[ignore = "generate a complete RSA-4096 key during pre-release verification"]
    "rsa4096-keygen",
    generate_4096,
    rsa4096
);
