// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_rsa_encrypt_oaep, tc_rsa_decrypt_oaep))]

use tiny_crypto_c_sys as sys;
use tiny_crypto_rust::{
    rsa::{oaep::*, WorkBudget, WorkspaceWord},
    Entropy, EntropyError, Error,
};
#[cfg(tc_rsa_decrypt_oaep)]
use {core::num::NonZeroUsize, tiny_crypto_rust::rsa::Blinding};

#[path = "support/rsa_padding.rs"]
mod fixture;
#[path = "support/rsa_components.rs"]
mod key_fixture;

const VECTORS: &str = include_str!("rsa_oaep.vectors");
const LABEL: &[u8] = b"tiny crypto oaep";
#[cfg(tc_rsa_decrypt_oaep)]
const WRONG_LABEL: &[u8] = b"tiny crypto oaEO";
const MESSAGE: &[u8] = b"firmware key";
#[cfg(tc_rsa_decrypt_oaep)]
const ATTEMPTS: NonZeroUsize = NonZeroUsize::MIN;

#[derive(Default)]
struct FixtureEntropy {
    calls: usize,
    fail: bool,
    blinding: bool,
}

impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(EntropyError);
        }
        if self.blinding {
            bytes.fill(0);
            *bytes.last_mut().unwrap() = 2;
        } else {
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = i as u8 + 1;
            }
        }
        Ok(())
    }
}

#[cfg(tc_rsa_encrypt_oaep)]
fn exercise_encrypt<const N: usize>(
    expected: &[u8; N],
    max_message: usize,
    words: usize,
    cost: u32,
    mut encrypt: impl FnMut(
        &[u8],
        &mut [u8; N],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        &mut FixtureEntropy,
    ) -> Result<(), Error>,
) {
    let mut entropy = FixtureEntropy::default();
    let mut scratch = vec![0x5a; words];
    let mut output = [0x5a; N];
    let mut work = WorkBudget::new(cost - 1);
    assert_eq!(
        encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Limit),
    );
    assert_eq!(work.remaining(), cost - 1);
    let mut work = WorkBudget::new(cost);
    assert_eq!(
        encrypt(
            MESSAGE,
            &mut output,
            &mut scratch[..words - 1],
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit),
    );
    assert_eq!(
        encrypt(
            &vec![0; max_message + 1],
            &mut output,
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Invalid),
    );
    assert_eq!(work.remaining(), cost);
    assert_eq!(entropy.calls, 0);
    assert_eq!(output, [0x5a; N]);
    assert!(scratch.iter().all(|&word| word == 0x5a));

    entropy.fail = true;
    assert_eq!(
        encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Entropy),
    );
    assert_eq!(entropy.calls, 1);
    assert_eq!(output, [0x5a; N]);
    assert!(scratch.iter().all(|&word| word == 0));

    let mut entropy = FixtureEntropy::default();
    let mut work = WorkBudget::new(cost);
    encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy).unwrap();
    assert_eq!(&output, expected);
    assert_eq!(work.remaining(), 0);
    assert_eq!(entropy.calls, 1);
    assert!(scratch.iter().all(|&word| word == 0));
}

#[cfg(tc_rsa_decrypt_oaep)]
fn exercise_decrypt(
    capacity: usize,
    words: usize,
    cost: u32,
    mut decrypt: impl for<'out> FnMut(
        &[u8],
        &'out mut [u8],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        &mut FixtureEntropy,
    ) -> Result<&'out mut [u8], Error>,
) {
    let mut entropy = FixtureEntropy {
        blinding: true,
        ..FixtureEntropy::default()
    };
    let mut plaintext = vec![0x5a; capacity];
    let mut scratch = vec![0x5a; words];

    let mut work = WorkBudget::new(cost - 1);
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), cost - 1);
    let mut work = WorkBudget::new(cost);
    assert_eq!(
        decrypt(
            LABEL,
            &mut plaintext[..capacity - 1],
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        decrypt(
            LABEL,
            &mut plaintext,
            &mut scratch[..words - 1],
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), cost);
    assert_eq!(entropy.calls, 0);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0x5a));

    entropy.fail = true;
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy),
        Err(Error::Entropy)
    );
    assert_eq!(entropy.calls, 1);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));

    let mut work = WorkBudget::new(cost);
    entropy.fail = false;
    assert_eq!(
        decrypt(
            WRONG_LABEL,
            &mut plaintext,
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Invalid)
    );
    assert_eq!(entropy.calls, 2);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));

    let mut work = WorkBudget::new(cost);
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy).unwrap(),
        MESSAGE,
    );
    assert_eq!(work.remaining(), 0);
    assert_eq!(entropy.calls, 3);
    assert!(plaintext[MESSAGE.len()..].iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));
}

macro_rules! oaep_case {
    (encrypt, $module:ident, $width:literal, $hash:ident, $mgf:ident) => {
        #[test]
        fn encrypt() {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PublicKey;
            type Cipher = Oaep<$width, $hash, $mgf>;

            let bits = (8 * $width).to_string();
            let mut fields = key_fixture::components(&bits);
            let [n, e] = core::array::from_fn(|_| fields.next().unwrap());
            let key = PublicKey::from_components(n.as_slice().try_into().unwrap(), &e).unwrap();
            let expected = fixture::vector::<$width>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_encrypt(
                &expected,
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::encrypt_workspace_words(),
                Cipher::encrypt_work(&key, LABEL).unwrap(),
                |message, ciphertext, scratch, work, entropy| {
                    Cipher::encrypt(&key, message, LABEL, ciphertext, scratch, work, entropy)
                },
            );
        }
    };
    (decrypt, $module:ident, $width:literal, $hash:ident, $mgf:ident) => {
        #[test]
        fn decrypt() {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PrivateKeyComponents;
            type Cipher = Oaep<$width, $hash, $mgf>;

            let bits = (8 * $width).to_string();
            let mut fields = key_fixture::components(&bits);
            let [n, e, d, p, q] = core::array::from_fn(|_| fields.next().unwrap());
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            let ciphertext =
                fixture::vector::<$width>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_decrypt(
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::decrypt_workspace_words(),
                Cipher::decrypt_work(&key, LABEL, ATTEMPTS).unwrap(),
                |label, plaintext, scratch, work, entropy| {
                    let options = DecryptionOptions::new(label, Blinding::new(entropy, ATTEMPTS));
                    Cipher::decrypt(&key, &ciphertext, plaintext, scratch, work, options)
                },
            );
        }
    };
    (decrypt_crt, $module:ident, $width:literal, $hash:ident, $mgf:ident) => {
        #[test]
        fn decrypt_crt() {
            use super::*;
            use tiny_crypto_rust::rsa::{$module::PrivateKeyComponents, CrtValues};
            type Cipher = Oaep<$width, $hash, $mgf>;

            let bits = (8 * $width).to_string();
            let mut fields = key_fixture::components(&bits);
            let [n, e, d, p, q, dp, dq, q_inverse] =
                core::array::from_fn(|_| fields.next().unwrap());
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            let crt = CrtValues {
                dp: &dp,
                dq: &dq,
                q_inverse: &q_inverse,
            };
            let ciphertext =
                fixture::vector::<$width>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_decrypt(
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::decrypt_workspace_words(),
                Cipher::decrypt_crt_work(&key, crt, LABEL, ATTEMPTS).unwrap(),
                |label, plaintext, scratch, work, entropy| {
                    let options = DecryptionOptions::new(label, Blinding::new(entropy, ATTEMPTS));
                    Cipher::decrypt_with_crt(
                        &key,
                        crt,
                        &ciphertext,
                        plaintext,
                        scratch,
                        work,
                        options,
                    )
                },
            );
        }
    };
}

macro_rules! oaep_profiles {
    ($(($test:ident, $module:ident, $width:literal, $hash:ident, $bytes:literal, $mgf:ident,
      $words:ident, [$($operation:ident),+], [$($private:ident)?])),+ $(,)?) => {
        $(
            mod $test {
                $(oaep_case!($operation, $module, $width, $hash, $mgf);)+
            }
        )+
        const SELECTED: &[(usize, &str, &str, &[&str])] =
            &[$(($width, stringify!($hash), stringify!($mgf), &[$(stringify!($operation)),+])),+];
    };
}

include!(concat!(env!("OUT_DIR"), "/oaep_profiles.rs"));

fn native_span(bytes: &[u8]) -> sys::TC_bytes {
    sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn reject_omitted(
    width: usize,
    method: &str,
    mut invoke: impl FnMut(
        &sys::TC_RSA_oaep_options,
        sys::TC_buffer,
        &sys::TC_RSA_workspace,
        &mut sys::TC_RSA_execution,
    ) -> sys::TC_RSA_result,
) {
    unsafe extern "C" fn reject(_: *mut core::ffi::c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    for (hash_name, hash, _) in fixture::HASHES {
        for (mgf_name, mgf_hash, _) in fixture::HASHES {
            if SELECTED.iter().any(|&(size, message, mgf, operations)| {
                (size, message, mgf) == (width, hash_name, mgf_name) && operations.contains(&method)
            }) {
                continue;
            }
            let options = sys::TC_RSA_oaep_options {
                hash,
                mgf_hash,
                label: native_span(LABEL),
            };
            let mut output = [0x5a; 512];
            let mut scratch = [0x5a; 4096];
            let mut execution = sys::TC_RSA_execution {
                random: sys::TC_random_source {
                    fill: Some(reject),
                    context: core::ptr::null_mut(),
                },
                random_attempts: 1,
                work: sys::TC_work_budget {
                    remaining: u32::MAX,
                },
            };
            let result = invoke(
                &options,
                sys::TC_buffer {
                    data: output.as_mut_ptr(),
                    capacity: width,
                },
                &sys::TC_RSA_workspace {
                    words: scratch.as_mut_ptr(),
                    capacity: scratch.len(),
                },
                &mut execution,
            );
            assert_eq!(
                result,
                sys::TC_result_TC_RESULT_UNSUPPORTED,
                "{method}: RSA-{} {hash_name} MGF1 {mgf_name}",
                width * 8,
            );
            assert_eq!(execution.work.remaining, u32::MAX);
            assert_eq!(output, [0x5a; 512]);
            assert!(scratch.iter().all(|&word| word == 0x5a));
        }
    }
}

#[test]
fn rejects_omitted_oaep_directions_and_hash_pairs() {
    for width in [128, 256, 384, 512] {
        let bits = (8 * width).to_string();
        let mut components = key_fixture::components(&bits);
        let n = components.next().unwrap();
        let e = components.next().unwrap();
        #[cfg(tc_rsa_encrypt_oaep)]
        let public = sys::TC_RSA_public_key {
            modulus: native_span(&n),
            exponent: native_span(&e),
        };

        #[cfg(tc_rsa_encrypt_oaep)]
        reject_omitted(
            width,
            "encrypt",
            |options, output, workspace, execution| unsafe {
                sys::TC_RSA_encrypt_oaep(
                    &public,
                    options,
                    native_span(MESSAGE),
                    output,
                    workspace,
                    execution,
                )
            },
        );

        #[cfg(tc_rsa_decrypt_oaep)]
        {
            let [d, p, q, dp, dq, q_inverse] = core::array::from_fn(|_| components.next().unwrap());
            let crt = sys::TC_RSA_crt {
                dp: native_span(&dp),
                dq: native_span(&dq),
                q_inverse: native_span(&q_inverse),
            };
            let ciphertext = [0; 512];
            for (method, crt) in [("decrypt", core::ptr::null()), ("decrypt_crt", &crt)] {
                let key = sys::TC_RSA_private_key {
                    public_key: sys::TC_RSA_public_key {
                        modulus: native_span(&n),
                        exponent: native_span(&e),
                    },
                    d: native_span(&d),
                    p: native_span(&p),
                    q: native_span(&q),
                    crt,
                };
                reject_omitted(width, method, |options, output, workspace, execution| {
                    let mut written = usize::MAX;
                    let status = unsafe {
                        sys::TC_RSA_decrypt_oaep(
                            &key,
                            options,
                            native_span(&ciphertext[..width]),
                            output,
                            &mut written,
                            workspace,
                            execution,
                        )
                    };
                    assert_eq!(written, usize::MAX);
                    status
                });
            }
        }
    }
}
