// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_encode_v15)]

use tiny_crypto_rust::{rsa::WorkBudget, Error};

macro_rules! v15_encoder {
    ($hash:ident, $digest_bytes:literal, $prefix:literal;
     $(($feature:literal, $test:ident, $module:ident, $bytes:literal)),+ $(,)?) => {$(
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $test() {
            use tiny_crypto_rust::rsa::$module::pkcs1v15::$hash;

            let digest = [0x42; $digest_bytes];
            let mut output = [0x55; $bytes];
            let mut work = WorkBudget::new($hash::encode_work() - 1);
            assert_eq!(
                $hash::encode(&digest, &mut output, &mut work),
                Err(Error::Limit)
            );
            assert_eq!(output, [0x55; $bytes]);
            assert_eq!(work.remaining(), $hash::encode_work() - 1);

            let mut work = WorkBudget::new($hash::encode_work());
            $hash::encode(&digest, &mut output, &mut work).unwrap();
            assert_eq!(work.remaining(), 0);
            let prefix = $prefix;
            let separator = output.len() - prefix.len() - digest.len() - 1;
            assert_eq!(output[..2], [0, 1]);
            assert!(output[2..separator].iter().all(|&x| x == 0xff));
            assert_eq!(output[separator], 0);
            assert_eq!(&output[separator + 1..separator + 1 + prefix.len()], prefix);
            assert_eq!(output[separator + 1 + prefix.len()..], digest);
        }
    )+};
}

v15_encoder!(
    Sha1, 20, b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";
    ("rsa1024-pkcs1v15-encode-sha1", rsa1024_sha1, rsa1024, 128),
    ("rsa2048-pkcs1v15-encode-sha1", rsa2048_sha1, rsa2048, 256),
    ("rsa3072-pkcs1v15-encode-sha1", rsa3072_sha1, rsa3072, 384),
    ("rsa4096-pkcs1v15-encode-sha1", rsa4096_sha1, rsa4096, 512),
);

v15_encoder!(
    Sha224, 28, b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c";
    ("rsa1024-pkcs1v15-encode-sha224", rsa1024_sha224, rsa1024, 128),
    ("rsa2048-pkcs1v15-encode-sha224", rsa2048_sha224, rsa2048, 256),
    ("rsa3072-pkcs1v15-encode-sha224", rsa3072_sha224, rsa3072, 384),
    ("rsa4096-pkcs1v15-encode-sha224", rsa4096_sha224, rsa4096, 512),
);

v15_encoder!(
    Sha256, 32, b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
    ("rsa1024-pkcs1v15-encode-sha256", rsa1024_sha256, rsa1024, 128),
    ("rsa2048-pkcs1v15-encode-sha256", rsa2048_sha256, rsa2048, 256),
    ("rsa3072-pkcs1v15-encode-sha256", rsa3072_sha256, rsa3072, 384),
    ("rsa4096-pkcs1v15-encode-sha256", rsa4096_sha256, rsa4096, 512),
);

v15_encoder!(
    Sha384, 48, b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30";
    ("rsa1024-pkcs1v15-encode-sha384", rsa1024_sha384, rsa1024, 128),
    ("rsa2048-pkcs1v15-encode-sha384", rsa2048_sha384, rsa2048, 256),
    ("rsa3072-pkcs1v15-encode-sha384", rsa3072_sha384, rsa3072, 384),
    ("rsa4096-pkcs1v15-encode-sha384", rsa4096_sha384, rsa4096, 512),
);

v15_encoder!(
    Sha512, 64, b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40";
    ("rsa1024-pkcs1v15-encode-sha512", rsa1024_sha512, rsa1024, 128),
    ("rsa2048-pkcs1v15-encode-sha512", rsa2048_sha512, rsa2048, 256),
    ("rsa3072-pkcs1v15-encode-sha512", rsa3072_sha512, rsa3072, 384),
    ("rsa4096-pkcs1v15-encode-sha512", rsa4096_sha512, rsa4096, 512),
);

#[cfg(all(
    tc_capability = "rsa2048-pkcs1v15-encode-sha256",
    tc_capability = "rsa3072-pkcs1v15-encode-sha384",
    not(tc_capability = "rsa2048-pkcs1v15-encode-sha384"),
    not(tc_capability = "rsa3072-pkcs1v15-encode-sha256"),
))]
#[test]
fn enabled_widths_and_hashes_do_not_cross() {
    use tiny_crypto_c_sys as sys;

    for (modulus_bytes, hash, digest_bytes) in [
        (256, sys::TC_hash_algorithm_TC_HASH_SHA384, 48),
        (384, sys::TC_hash_algorithm_TC_HASH_SHA256, 32),
    ] {
        let options = sys::TC_RSA_v15_options { hash };
        assert_eq!(
            unsafe { sys::TC_RSA_encode_v15_work(&options, modulus_bytes) },
            0
        );
        let digest = [0x42; 48];
        let mut output = [0x55; 384];
        let mut work = sys::TC_work_budget {
            remaining: u32::MAX,
        };
        let result = unsafe {
            sys::TC_RSA_encode_v15_digest(
                &options,
                sys::TC_bytes {
                    data: digest.as_ptr(),
                    length: digest_bytes,
                },
                sys::TC_buffer {
                    data: output.as_mut_ptr(),
                    capacity: modulus_bytes,
                },
                &mut work,
            )
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
        assert_eq!(output, [0x55; 384]);
        assert_eq!(work.remaining, u32::MAX);
    }
}
