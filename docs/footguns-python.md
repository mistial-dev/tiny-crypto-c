<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footguns in Python

Footgun operations live in `tiny_crypto.footguns` and take the `Crypto` instance first. The native
library needs the matching switch and raises `NotImplementedError` without it.
`footguns.enabled(crypto)` reports its switches.

[Footgun switches](footguns.md) lists the switches and the other pages.

## Turning a switch on

```sh
cmake -S . -B build -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_FOOTGUN_SHORT_TAGS=ON
```

## Short tags

Switch: `TC_FOOTGUN_SHORT_TAGS` in the library.

Unlocks: MAC and AEAD tags under the ordinary minimum. The minimum depends on the algorithm, and
[Short tag lengths](footguns.md#short-tag-lengths) lists it. HMAC tags under 16 bytes need the
switch, and HMAC-SHA-384 and SHA-512 set a higher minimum.

```python
from tiny_crypto import Mac, footguns


def tag4(crypto, key, message):
    return footguns.mac(crypto, Mac.HMAC_SHA256, key, message, 4)
```

Risk: An attacker forges a message by guessing its tag. A 4-byte tag passes one guess in 2^32, and a
system that accepts many attempts reaches that quickly. Short GCM tags also leak information about
the hash subkey (NIST SP 800-38D Appendix C, SP 800-107 Rev. 1 section 5.3.3).

Shipped targets that set it: None.

Instead: Send a full tag, or at least the ordinary minimum for the algorithm.

## One-key DES

Switch: `TC_FOOTGUN_SINGLE_DES` in the library.

Unlocks: DES with an 8-byte key: the cipher, CMAC and the KDF PRF.

Python has no operation behind this switch. The native build is the only gate, and a library without
it rejects the 8-byte key.

```python
from tiny_crypto import Mac


def des_cmac(crypto, key, message):
    return crypto.mac(Mac.DES_CMAC, key, message, 8)
```

Risk: The key has 56 bits and exhaustive search recovers it (FIPS 46-3 is withdrawn, and NIST SP
800-67 Rev. 2 specifies only TDEA).

Shipped targets that set it: `desfire`, for the MIFARE DESFire protocol.

Instead: Use AES. Keep DES for cards whose protocol requires it.

## Weak DES keys

Switch: `TC_FOOTGUN_DES_WEAK_KEYS` in the library.

Unlocks: Acceptance of weak, semi-weak and degenerate DES and TDEA keys.

Python has no operation behind this switch. The native build is the only gate.

Risk: Encryption under a weak key is its own inverse, and semi-weak keys come in pairs that undo
each other. A TDEA bundle with equal adjacent components is single DES (NIST SP 800-67 Rev. 2
section 3.3.2).

Shipped targets that set it: `desfire`, whose cards ship with all-zero keys.

Instead: Generate random keys with distinct components and leave the rejection on.

## Raw RSA

Switch: `TC_FOOTGUN_RSA_RAW` in the library.

Unlocks: The RSA public and private operations without padding.

```python
from tiny_crypto import footguns


def apply_public(crypto, modulus, exponent, representative):
    return footguns.rsa_raw_public(crypto, modulus, exponent, representative)
```

Risk: The primitive is deterministic and multiplicative. An attacker can combine signatures into a
forgery, test guesses of a plaintext and use a decryption oracle on related ciphertexts (RFC 8017
section 5 defines the primitives as parts of a scheme).

Shipped targets that set it: None.

Instead: Use RSA-PSS for signatures and RSA-OAEP for encryption, or PKCS #1 v1.5 where a standard
requires it.

## EAX'

Switch: `TC_FOOTGUN_EAX_PRIME` in the library.

Unlocks: ANSI C12.22 EAX' (EAX-prime).

```python
from tiny_crypto import footguns


def seal(crypto, key, header, plaintext):
    return footguns.eax_prime_seal(crypto, key, header, plaintext)
```

Risk: The tag is fixed at 4 bytes, so one forgery attempt in 2^32 passes. Messages with a cleartext
of one block or less could be forged without the key (Minematsu, Lucks, Morita and Iwata, FSE 2013).
The library refuses those, and the tag stays short.

Shipped targets that set it: None.

Instead: Use AES-GCM, CCM or EAX with a 16-byte tag. Keep EAX' for ANSI C12.22 peers.

## CITE test identifiers

Switch: `TC_FOOTGUN_CITE_TEST_OIDS` in the library with `TC_PIV_CITE_TEST_OIDS`.

Unlocks: The CITE test identifiers in place of the production PIV identifiers.

Python has no operation behind this switch. The native build is the only gate.

Risk: A production system built this way accepts test credentials and rejects production ones.

Shipped targets that set it: None.

Instead: Keep the production identifiers. Use a separate test build for CITE fixtures.

## Unsigned TWIC CHUID

Switch: `TC_FOOTGUN_UNSIGNED_CHUID` in the library.

Unlocks: Reading a TWIC unsigned CHUID on its own.

```python
from tiny_crypto import footguns


def read_unsigned(crypto, encoded):
    return footguns.unsigned_chuid(crypto, encoded, wrapped=False)
```

Risk: Nothing authenticates the object. Anyone can write a card with any FASC-N and GUID (TWIC Part
2 v5 section 4.6.1).

Shipped targets that set it: None.

Instead: Validate the signed CHUID, or check the unsigned one against an authenticated Security
Object.

## Unchecked signing certificate

Switch: `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` in the library.

Unlocks: CMS verification that skips the signingCertificate comparison.

`cms_signer_verify`, `build_cms_path`, `validate_piv_credential`, `check_piv_card` and `prove_keys`
have the same `_unchecked_signing_certificate` form.

```python
from tiny_crypto import footguns


def validate_without_comparison(crypto, message, content_type, trust, at):
    return footguns.validate_cms_unchecked_signing_certificate(
        crypto, message, content_type, trust, at)
```

Risk: The signature verifies under any certificate for the same key. That certificate can name
another subject, usage, policy or validity period (RFC 2634 section 5.4, RFC 5035 section 3).

Shipped targets that set it: None.

Instead: Keep the comparison and supply the signer certificate. With the comparison on, a message
that carries signingCertificate or signingCertificateV2 and is verified with a key alone returns
unsupported, and so does an ESSCertID (SHA-1) identifier in a build without SHA-1.
