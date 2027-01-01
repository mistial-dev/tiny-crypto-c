<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footguns in safe Rust and the sys crate

Each switch is a Cargo feature of `tiny-crypto-rust` and `tiny-crypto-c-sys`. The gated items exist
only with the feature. The sys crate compiles the C library with the matching switch and exposes the
C declarations, so [the C page](footguns-c.md) shows the calls for sys users. Cargo unifies
features, so one crate that enables a footgun enables it for the whole build.

[Footgun switches](footguns.md) lists the switches and the other pages.

## Turning a switch on

```toml
tiny-crypto-rust = { version = "5.0", features = ["hmac-sha256", "footgun-short-tags"] }
```

## Short tags

Switch: Cargo feature `footgun-short-tags`.

Unlocks: MAC and AEAD tags under the ordinary minimum. The minimum depends on the algorithm, and
[Short tag lengths](footguns.md#short-tag-lengths) lists it. HMAC tags under 16 bytes need the
switch, and HMAC-SHA-384 and SHA-512 set a higher minimum.

The gated methods carry `short_tag` in their names.

```rust
use tiny_crypto_rust::{mac::hmac::Sha256, Error};

pub fn tag4(key: &[u8], message: &[u8]) -> Result<[u8; 4], Error> {
    let mut tag = [0; 4];
    Sha256::authenticate_short_tag(key, message, &mut tag)?;
    Ok(tag)
}
```

Risk: An attacker forges a message by guessing its tag. A 4-byte tag passes one guess in 2^32, and a
system that accepts many attempts reaches that quickly. Short GCM tags also leak information about
the hash subkey (NIST SP 800-38D Appendix C, SP 800-107 Rev. 1 section 5.3.3).

Shipped targets that set it: None.

Instead: Send a full tag, or at least the ordinary minimum for the algorithm.

## One-key DES

Switch: Cargo feature `footgun-single-des`.

Unlocks: DES with an 8-byte key: the cipher, CMAC and the KDF PRF.

```rust
use tiny_crypto_rust::{des::Des, Error};

pub fn encrypt(key: &[u8; 8], block: &mut [u8; 8]) -> Result<(), Error> {
    Des::new(key)?.encrypt_block(block)
}
```

Risk: The key has 56 bits and exhaustive search recovers it (FIPS 46-3 is withdrawn, and NIST SP
800-67 Rev. 2 specifies only TDEA).

Shipped targets that set it: `desfire`, for the MIFARE DESFire protocol.

Instead: Use AES. Keep DES for cards whose protocol requires it.

## Weak DES keys

Switch: Cargo feature `footgun-des-weak-keys`.

Unlocks: Acceptance of weak, semi-weak and degenerate DES and TDEA keys.

This feature adds no item. It changes which keys the DES and TDEA constructors accept.

```rust
use tiny_crypto_rust::{des::Tdea2Key, Error};

/// The factory key of a DESFire card. Its two halves are equal.
pub fn factory_key() -> Result<Tdea2Key, Error> {
    Tdea2Key::new(&[0; 16])
}
```

Risk: Encryption under a weak key is its own inverse, and semi-weak keys come in pairs that undo
each other. A TDEA bundle with equal adjacent components is single DES (NIST SP 800-67 Rev. 2
section 3.3.2).

Shipped targets that set it: `desfire`, whose cards ship with all-zero keys.

Instead: Generate random keys with distinct components and leave the rejection on.

## Raw RSA

Switch: Cargo feature `footgun-rsa-raw`.

Unlocks: The RSA public and private operations without padding.

```rust
use tiny_crypto_rust::{
    rsa::{rsa2048::PublicKey, WorkBudget, WorkspaceWord},
    Error,
};

pub fn apply_public(
    key: &PublicKey<'_>,
    input: &[u8; 256],
    output: &mut [u8; 256],
    scratch: &mut [WorkspaceWord],
    work: &mut WorkBudget,
) -> Result<(), Error> {
    key.apply_raw(input, output, scratch, work)
}
```

Risk: The primitive is deterministic and multiplicative. An attacker can combine signatures into a
forgery, test guesses of a plaintext and use a decryption oracle on related ciphertexts (RFC 8017
section 5 defines the primitives as parts of a scheme).

Shipped targets that set it: None.

Instead: Use RSA-PSS for signatures and RSA-OAEP for encryption, or PKCS #1 v1.5 where a standard
requires it.

## EAX'

Switch: Cargo feature `footgun-eax-prime`.

Unlocks: ANSI C12.22 EAX' (EAX-prime).

```rust
use tiny_crypto_rust::{aead::eax_prime, Error};

pub fn seal(key: &[u8; 16], header: &[u8], payload: &mut [u8]) -> Result<(), Error> {
    let _tag = eax_prime::Aes128::new(key).seal_in_place(header, payload)?;
    Ok(())
}
```

Risk: The tag is fixed at 4 bytes, so one forgery attempt in 2^32 passes. Messages with a cleartext
of one block or less could be forged without the key (Minematsu, Lucks, Morita and Iwata, FSE 2013).
The library refuses those, and the tag stays short.

Shipped targets that set it: None.

Instead: Use AES-GCM, CCM or EAX with a 16-byte tag. Keep EAX' for ANSI C12.22 peers.

## CITE test identifiers

Switch: Cargo feature `footgun-cite-test-oids` with `piv_cite_test_oids = true`.

Unlocks: The CITE test identifiers in place of the production PIV identifiers.

This feature adds no item. The application manifest that `TINY_CRYPTO_CONFIG` names selects the test
identifiers:

```toml
schema = 1
select = ["piv-certificate-profile", "footgun-cite-test-oids"]
piv_cite_test_oids = true
```

Risk: A production system built this way accepts test credentials and rejects production ones.

Shipped targets that set it: None.

Instead: Keep the production identifiers. Use a separate test build for CITE fixtures.

## Unsigned TWIC CHUID

Switch: Cargo feature `footgun-unsigned-chuid`.

Unlocks: Reading a TWIC unsigned CHUID on its own.

```rust
use tiny_crypto_rust::piv::objects::{Chuid, ChuidProfile, ContainerEncoding};
use tiny_crypto_rust::Error;

pub fn read_unsigned(object: &[u8]) -> Result<Chuid<'_>, Error> {
    Chuid::read(object, ContainerEncoding::Contents, ChuidProfile::TwicUnsigned)
}
```

Risk: Nothing authenticates the object. Anyone can write a card with any FASC-N and GUID (TWIC Part
2 v5 section 4.6.1).

Shipped targets that set it: None.

Instead: Validate the signed CHUID, or check the unsigned one against an authenticated Security
Object.

## Unchecked signing certificate

Switch: Cargo feature `footgun-unchecked-signing-certificate`.

Unlocks: CMS verification that skips the signingCertificate comparison.

The feature adds `VerificationPolicy::with_unchecked_signing_certificate`. Every operation that
takes the returned policy skips the comparison.

```rust
use tiny_crypto_rust::cms::VerificationPolicy;

/// Only for an application that compares the attribute itself.
pub fn without_comparison() -> VerificationPolicy {
    VerificationPolicy::default().with_unchecked_signing_certificate()
}
```

Risk: The signature verifies under any certificate for the same key. That certificate can name
another subject, usage, policy or validity period (RFC 2634 section 5.4, RFC 5035 section 3).

Shipped targets that set it: None.

Instead: Keep the comparison and supply the signer certificate. With the comparison on, a message
that carries signingCertificate or signingCertificateV2 and is verified with a key alone returns
unsupported, and so does an ESSCertID (SHA-1) identifier in a build without SHA-1.
