// SPDX-License-Identifier: GPL-2.0-or-later
//! Streaming authenticators compare received tags themselves.
#![cfg(feature = "full")]

use tiny_crypto_rust::{mac::cmac, mac::hmac::Sha256, mac::kmac256, Error};

#[test]
fn hmac_stream_verifies_full_truncated_and_short_tags() {
    let tag = Sha256::authenticate(b"key", b"message").unwrap();
    let stream = || {
        let mut stream = Sha256::authenticator(b"key").unwrap();
        stream.update(b"mess").unwrap();
        stream.update(b"age").unwrap();
        stream
    };
    assert_eq!(stream().finalize_verify(&tag), Ok(()));
    assert_eq!(
        stream().finalize_verify(&tag[..Sha256::MIN_TAG_BYTES]),
        Ok(())
    );
    let short = &tag[..Sha256::MIN_TAG_BYTES - 1];
    assert_eq!(stream().finalize_verify(short), Err(Error::Argument));
    #[cfg(tc_footgun_short_tags)]
    assert_eq!(stream().finalize_verify_short_tag(short), Ok(()));
    let mut wrong = tag;
    wrong[0] ^= 1;
    assert_eq!(stream().finalize_verify(&wrong), Err(Error::Invalid));
    assert_eq!(stream().finalize_verify(&[]), Err(Error::Argument));
}

#[test]
fn cmac_stream_verifies_tags() {
    let key = cmac::Aes128::new(&[7; 16]);
    let tag = key.authenticate(b"message").unwrap();
    let stream = || {
        let mut stream = key.authenticator().unwrap();
        stream.update(b"message").unwrap();
        stream
    };
    assert_eq!(stream().finalize_verify(&tag), Ok(()));
    #[cfg(tc_footgun_short_tags)]
    assert_eq!(
        stream().finalize_verify_short_tag(&tag[..cmac::MIN_TAG_BYTES]),
        Err(Error::Argument)
    );
    let mut wrong = tag;
    wrong[15] ^= 1;
    assert_eq!(stream().finalize_verify(&wrong), Err(Error::Invalid));
}

#[test]
fn kmac_stream_verifies_tags() {
    let mut tag = [0; 32];
    let stream = || {
        let mut stream = kmac256::Authenticator::new(&[7; 32], b"test").unwrap();
        stream.update(b"message").unwrap();
        stream
    };
    stream().finalize_into(&mut tag).unwrap();
    assert_eq!(stream().finalize_verify(&tag), Ok(()));
    tag[0] ^= 1;
    assert_eq!(stream().finalize_verify(&tag), Err(Error::Invalid));
    assert_eq!(
        stream().finalize_verify(&[0; kmac256::Authenticator::MAX_VERIFY_BYTES + 1]),
        Err(Error::Limit)
    );
}
