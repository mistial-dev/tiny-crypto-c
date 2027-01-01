<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footguns in the Rust host crate

The host crate calls the shared library through the [host ABI](ffi.md#rust-host-abi). An item behind
a footgun needs the crate feature, and the library needs the build switch. `parse::footguns()`
reports the switches of the loaded library. A request for a footgun the library was built without
returns an unsupported status.

[Footgun switches](footguns.md) lists the switches and the other pages.

## Turning a switch on

```sh
cargo build --features footgun-short-tags
cmake -S . -B build -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_FOOTGUN_SHORT_TAGS=ON
```

The examples name the crate `tiny_crypto_host`.

## Short tags

Switch: Cargo feature `footgun-short-tags`.

Unlocks: MAC and AEAD tags under the ordinary minimum. The minimum depends on the algorithm, and
[Short tag lengths](footguns.md#short-tag-lengths) lists it. HMAC tags under 16 bytes need the
switch, and HMAC-SHA-384 and SHA-512 set a higher minimum.

AEAD calls use `Aead::with_short_tag`, and GCM streams use `with_short_tag`.

```rust
use tiny_crypto_host::mac::{Algorithm, Error, TagPolicy};

pub fn tag4(key: &[u8], message: &[u8]) -> Result<[u8; 4], Error> {
    let mut tag = [0; 4];
    Algorithm::HmacSha256.generate(key, message, TagPolicy::Short, &mut tag)?;
    Ok(tag)
}
```

Risk: An attacker forges a message by guessing its tag. A 4-byte tag passes one guess in 2^32, and a
system that accepts many attempts reaches that quickly. Short GCM tags also leak information about
the hash subkey (NIST SP 800-38D Appendix C, SP 800-107 Rev. 1 section 5.3.3).

Shipped targets that set it: None.

Instead: Send a full tag, or at least the ordinary minimum for the algorithm.

## One-key DES

Switch: `TC_FOOTGUN_SINGLE_DES` in the library.

Unlocks: DES with an 8-byte key: the cipher, CMAC and the KDF PRF.

The crate has no item behind this switch. The native build is the only gate, and a library without
it rejects the 8-byte key.

```rust
use tiny_crypto_host::mac::{Algorithm, Error, TagPolicy};

pub fn des_cmac(key: &[u8; 8], message: &[u8], tag: &mut [u8; 8]) -> Result<(), Error> {
    Algorithm::DesCmac.generate(key, message, TagPolicy::Default, tag)
}
```

Risk: The key has 56 bits and exhaustive search recovers it (FIPS 46-3 is withdrawn, and NIST SP
800-67 Rev. 2 specifies only TDEA).

Shipped targets that set it: `desfire`, for the MIFARE DESFire protocol.

Instead: Use AES. Keep DES for cards whose protocol requires it.

## Weak DES keys

Switch: `TC_FOOTGUN_DES_WEAK_KEYS` in the library.

Unlocks: Acceptance of weak, semi-weak and degenerate DES and TDEA keys.

The crate has no operation behind this switch. The native build is the only gate.

Risk: Encryption under a weak key is its own inverse, and semi-weak keys come in pairs that undo
each other. A TDEA bundle with equal adjacent components is single DES (NIST SP 800-67 Rev. 2
section 3.3.2).

Shipped targets that set it: `desfire`, whose cards ship with all-zero keys.

Instead: Generate random keys with distinct components and leave the rejection on.

## Raw RSA

Switch: Cargo feature `footgun-rsa-raw`.

Unlocks: The RSA public and private operations without padding.

`RsaOperation::Private` is the other item behind this feature.

```rust
use tiny_crypto_host::asymmetric::{rsa_raw_public, Error};

pub fn apply_public<'a>(
    modulus: &[u8],
    exponent: &[u8],
    input: &[u8],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    rsa_raw_public(modulus, exponent, input, output)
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
use tiny_crypto_host::aead::{Aead, Error, Mode};

pub fn seal(key: &[u8], header: &[u8], payload: &mut [u8], tag: &mut [u8; 4]) -> Result<(), Error> {
    Aead::new(Mode::EaxPrime, key).seal_in_place(header, &[], payload, tag)
}
```

Risk: The tag is fixed at 4 bytes, so one forgery attempt in 2^32 passes. Messages with a cleartext
of one block or less could be forged without the key (Minematsu, Lucks, Morita and Iwata, FSE 2013).
The library refuses those, and the tag stays short.

Shipped targets that set it: None.

Instead: Use AES-GCM, CCM or EAX with a 16-byte tag. Keep EAX' for ANSI C12.22 peers.

## CITE test identifiers

Switch: `TC_FOOTGUN_CITE_TEST_OIDS` and `TC_PIV_CITE_TEST_OIDS` in the library.

Unlocks: The CITE test identifiers in place of the production PIV identifiers.

The crate has no operation behind this switch. The native build is the only gate.

Risk: A production system built this way accepts test credentials and rejects production ones.

Shipped targets that set it: None.

Instead: Keep the production identifiers. Use a separate test build for CITE fixtures.

## Unsigned TWIC CHUID

Switch: Cargo feature `footgun-unsigned-chuid`.

Unlocks: Reading a TWIC unsigned CHUID on its own.

```rust
use tiny_crypto_host::identity::{Chuid, ChuidProfile, Encoding, Error};

pub fn read_unsigned(object: &[u8]) -> Result<Chuid<'_>, Error> {
    ChuidProfile::TwicUnsigned.read(object, Encoding::Contents)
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

The feature adds a method beside each operation that compares the attribute. Each takes the same
arguments as the ordinary method.

| Ordinary method                  | Added by the feature                                         |
| -------------------------------- | ------------------------------------------------------------ |
| `SignerInfo::verify`             | `verify_with_unchecked_signing_certificate`                  |
| `Trust::validate_cms`            | `validate_cms_with_unchecked_signing_certificate`            |
| `Trust::build_cms_path`          | `build_cms_path_with_unchecked_signing_certificate`          |
| `Trust::validate_credential`     | `validate_credential_with_unchecked_signing_certificate`     |
| `Inventory::check`               | `check_with_unchecked_signing_certificate`                   |
| `Inventory::check_with_evidence` | `check_with_evidence_and_unchecked_signing_certificate`      |
| `Link::prove_keys`               | `prove_keys_with_unchecked_signing_certificate`              |
| `Link::prove_keys_with_evidence` | `prove_keys_with_evidence_and_unchecked_signing_certificate` |

```rust
use tiny_crypto_host::{
    parse::Error,
    validation::{CmsRequest, Report, Trust},
};

/// Only for an application that compares the attribute itself.
pub fn validate_without_comparison(
    trust: &mut Trust<'_>,
    message: &[u8],
    request: &CmsRequest<'_>,
) -> Result<Report, Error> {
    trust.validate_cms_with_unchecked_signing_certificate(message, request)
}
```

Risk: The signature verifies under any certificate for the same key. That certificate can name
another subject, usage, policy or validity period (RFC 2634 section 5.4, RFC 5035 section 3).

Shipped targets that set it: None.

Instead: Keep the comparison and supply the signer certificate. With the comparison on, a message
that carries signingCertificate or signingCertificateV2 and is verified with a key alone returns
unsupported, and so does an ESSCertID (SHA-1) identifier in a build without SHA-1.
