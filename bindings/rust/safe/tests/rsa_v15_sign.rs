// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_sign_v15)]

use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    rsa::{Blinding, WorkBudget, WorkspaceWord},
    Entropy, EntropyError, Error,
};

fn decode(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn components(bits: &str) -> impl Iterator<Item = Vec<u8>> + '_ {
    include_str!("rsa_key_inspection.vectors")
        .lines()
        .find_map(|line| line.strip_prefix(bits)?.strip_prefix(' '))
        .unwrap()
        .split_whitespace()
        .map(decode)
}

fn expected_signature(bits: &str, hash: &str) -> Vec<u8> {
    decode(
        include_str!("rsa_v15_sign.vectors")
            .lines()
            .find_map(|line| {
                line.strip_prefix(bits)?
                    .strip_prefix(' ')?
                    .strip_prefix(hash)?
                    .strip_prefix(' ')
            })
            .unwrap(),
    )
}

#[derive(Default)]
struct FixtureEntropy {
    calls: usize,
    fail: bool,
}

impl Entropy for FixtureEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(EntropyError);
        }
        output.fill(0);
        *output.last_mut().unwrap() = 2;
        Ok(())
    }
}

const ONE_ATTEMPT: NonZeroUsize = NonZeroUsize::MIN;

fn exercise<const N: usize>(
    expected: &[u8],
    workspace_words: usize,
    required: u32,
    mut sign: impl FnMut(
        &mut [u8; N],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        &mut FixtureEntropy,
    ) -> Result<(), Error>,
) {
    let mut scratch = vec![0x55; workspace_words];
    let mut output = [0x55; N];
    let mut entropy = FixtureEntropy::default();

    let mut work = WorkBudget::new(required - 1);
    assert_eq!(
        sign(&mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), required - 1);
    assert_eq!(entropy.calls, 0);
    assert_eq!(output, [0x55; N]);
    assert!(scratch.iter().all(|&word| word == 0x55));

    let mut work = WorkBudget::new(required);
    assert_eq!(
        sign(
            &mut output,
            &mut scratch[..workspace_words - 1],
            &mut work,
            &mut entropy,
        ),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), required);
    assert_eq!(entropy.calls, 0);
    assert_eq!(output, [0x55; N]);

    entropy.fail = true;
    assert_eq!(
        sign(&mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Entropy)
    );
    assert_eq!(entropy.calls, 1);
    assert_eq!(output, [0x55; N]);
    assert!(scratch.iter().all(|&word| word == 0));

    let mut entropy = FixtureEntropy::default();
    let mut work = WorkBudget::new(required);
    sign(&mut output, &mut scratch, &mut work, &mut entropy).unwrap();
    assert_eq!(output, expected);
    assert_eq!(entropy.calls, 1);
    assert_eq!(work.remaining(), 0);
    assert!(scratch.iter().all(|&word| word == 0));
}

macro_rules! signing_cases {
    ($bits:literal, $module:ident, $n:literal; $(($name:ident, $digest:ident, $h:literal,
      $hash:literal, $full:literal, $crt:literal)),+ $(,)?) => {
        mod $module {
            $(
                #[cfg(any(tc_capability = $full, tc_capability = $crt))]
                mod $name {
                    use super::super::*;
                    use tiny_crypto_rust::rsa::$module::{pkcs1v15::$digest, PrivateKeyComponents};

                    #[test]
                    fn signs_precomputed_digest() {
                        let mut components = components($bits);
                        let n: [u8; $n] = components.next().unwrap().try_into().unwrap();
                        let e = components.next().unwrap();
                        let d = components.next().unwrap();
                        let p = components.next().unwrap();
                        let q = components.next().unwrap();
                        let key = PrivateKeyComponents::from_components(&n, &e, &d, &p, &q);
                        let digest = [0x42; $h];
                        let expected = expected_signature($bits, $hash);
                        let words = $digest::signing_workspace_words();

                        #[cfg(tc_capability = $full)]
                        exercise(
                            &expected,
                            words,
                            $digest::signing_work(&key, ONE_ATTEMPT).unwrap(),
                            |output, scratch, work, entropy| $digest::sign(
                                &key, &digest, output, scratch, work, Blinding::new(entropy, ONE_ATTEMPT),
                            ),
                        );

                        #[cfg(tc_capability = $crt)]
                        {
                            use tiny_crypto_rust::rsa::CrtValues;

                            let dp = components.next().unwrap();
                            let dq = components.next().unwrap();
                            let q_inverse = components.next().unwrap();
                            let crt = CrtValues { dp: &dp, dq: &dq, q_inverse: &q_inverse };
                            exercise(
                                &expected,
                                words,
                                $digest::signing_crt_work(&key, crt, ONE_ATTEMPT).unwrap(),
                                |output, scratch, work, entropy| $digest::sign_with_crt(
                                    &key, crt, &digest, output, scratch, work,
                                    Blinding::new(entropy, ONE_ATTEMPT),
                                ),
                            );
                        }
                    }
                }
            )+
        }
    };
}

signing_cases!("1024", rsa1024, 128;
    (sha1, Sha1, 20, "sha1", "rsa1024-pkcs1v15-sign-sha1", "rsa1024-pkcs1v15-sign-crt-sha1"),
    (sha224, Sha224, 28, "sha224", "rsa1024-pkcs1v15-sign-sha224", "rsa1024-pkcs1v15-sign-crt-sha224"),
    (sha256, Sha256, 32, "sha256", "rsa1024-pkcs1v15-sign-sha256", "rsa1024-pkcs1v15-sign-crt-sha256"),
    (sha384, Sha384, 48, "sha384", "rsa1024-pkcs1v15-sign-sha384", "rsa1024-pkcs1v15-sign-crt-sha384"),
    (sha512, Sha512, 64, "sha512", "rsa1024-pkcs1v15-sign-sha512", "rsa1024-pkcs1v15-sign-crt-sha512"),
);

signing_cases!("2048", rsa2048, 256;
    (sha1, Sha1, 20, "sha1", "rsa2048-pkcs1v15-sign-sha1", "rsa2048-pkcs1v15-sign-crt-sha1"),
    (sha224, Sha224, 28, "sha224", "rsa2048-pkcs1v15-sign-sha224", "rsa2048-pkcs1v15-sign-crt-sha224"),
    (sha256, Sha256, 32, "sha256", "rsa2048-pkcs1v15-sign-sha256", "rsa2048-pkcs1v15-sign-crt-sha256"),
    (sha384, Sha384, 48, "sha384", "rsa2048-pkcs1v15-sign-sha384", "rsa2048-pkcs1v15-sign-crt-sha384"),
    (sha512, Sha512, 64, "sha512", "rsa2048-pkcs1v15-sign-sha512", "rsa2048-pkcs1v15-sign-crt-sha512"),
);

signing_cases!("3072", rsa3072, 384;
    (sha1, Sha1, 20, "sha1", "rsa3072-pkcs1v15-sign-sha1", "rsa3072-pkcs1v15-sign-crt-sha1"),
    (sha224, Sha224, 28, "sha224", "rsa3072-pkcs1v15-sign-sha224", "rsa3072-pkcs1v15-sign-crt-sha224"),
    (sha256, Sha256, 32, "sha256", "rsa3072-pkcs1v15-sign-sha256", "rsa3072-pkcs1v15-sign-crt-sha256"),
    (sha384, Sha384, 48, "sha384", "rsa3072-pkcs1v15-sign-sha384", "rsa3072-pkcs1v15-sign-crt-sha384"),
    (sha512, Sha512, 64, "sha512", "rsa3072-pkcs1v15-sign-sha512", "rsa3072-pkcs1v15-sign-crt-sha512"),
);

signing_cases!("4096", rsa4096, 512;
    (sha1, Sha1, 20, "sha1", "rsa4096-pkcs1v15-sign-sha1", "rsa4096-pkcs1v15-sign-crt-sha1"),
    (sha224, Sha224, 28, "sha224", "rsa4096-pkcs1v15-sign-sha224", "rsa4096-pkcs1v15-sign-crt-sha224"),
    (sha256, Sha256, 32, "sha256", "rsa4096-pkcs1v15-sign-sha256", "rsa4096-pkcs1v15-sign-crt-sha256"),
    (sha384, Sha384, 48, "sha384", "rsa4096-pkcs1v15-sign-sha384", "rsa4096-pkcs1v15-sign-crt-sha384"),
    (sha512, Sha512, 64, "sha512", "rsa4096-pkcs1v15-sign-sha512", "rsa4096-pkcs1v15-sign-crt-sha512"),
);

#[cfg(all(
    tc_capability = "rsa2048-pkcs1v15-sign-sha256",
    tc_capability = "rsa3072-pkcs1v15-sign-crt-sha384",
    not(any(
        tc_capability = "rsa2048-pkcs1v15-sign-crt-sha256",
        tc_capability = "rsa2048-pkcs1v15-sign-sha384",
        tc_capability = "rsa3072-pkcs1v15-sign-sha384",
        tc_capability = "rsa3072-pkcs1v15-sign-crt-sha256"
    ))
))]
#[test]
fn signing_selectors_keep_width_digest_and_private_mode_together() {
    use core::{ffi::c_void, ptr};
    use tiny_crypto_c_sys as sys;

    unsafe extern "C" fn reject(_: *mut c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    let sha256 = (sys::TC_hash_algorithm_TC_HASH_SHA256, 32);
    let sha384 = (sys::TC_hash_algorithm_TC_HASH_SHA384, 48);
    for (bits, (hash, digest_bytes), with_crt) in [
        ("2048", sha256, true),
        ("2048", sha384, false),
        ("3072", sha384, false),
        ("3072", sha256, true),
    ] {
        let mut fields = components(bits);
        let [n, e, d, p, q, dp, dq, q_inverse] = core::array::from_fn(|_| fields.next().unwrap());
        let crt = sys::TC_RSA_crt {
            dp: span(&dp),
            dq: span(&dq),
            q_inverse: span(&q_inverse),
        };
        let key = sys::TC_RSA_private_key {
            public_key: sys::TC_RSA_public_key {
                modulus: span(&n),
                exponent: span(&e),
            },
            d: span(&d),
            p: span(&p),
            q: span(&q),
            crt: if with_crt { &crt } else { ptr::null() },
        };
        let words = unsafe {
            sys::TC_RSA_workspace_words(sys::TC_RSA_operation_TC_RSA_OPERATION_SIGN, n.len() * 8)
        };
        let mut scratch = vec![0x55; words];
        let mut output = vec![0x55; n.len()];
        let mut execution = sys::TC_RSA_execution {
            random: sys::TC_random_source {
                fill: Some(reject),
                context: ptr::null_mut(),
            },
            random_attempts: 1,
            work: sys::TC_work_budget {
                remaining: u32::MAX,
            },
        };
        let result = unsafe {
            sys::TC_RSA_sign_v15_digest(
                &key,
                &sys::TC_RSA_v15_options { hash },
                span(&[0x42; 48][..digest_bytes]),
                sys::TC_buffer {
                    data: output.as_mut_ptr(),
                    capacity: output.len(),
                },
                &sys::TC_RSA_workspace {
                    words: scratch.as_mut_ptr(),
                    capacity: scratch.len(),
                },
                &mut execution,
            )
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
        assert_eq!(execution.work.remaining, u32::MAX);
        assert!(output.iter().all(|&byte| byte == 0x55));
        assert!(scratch.iter().all(|&word| word == 0x55));
    }
}
