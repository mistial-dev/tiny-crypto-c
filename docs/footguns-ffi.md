<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footguns in the C host ABI

The switches are fixed when the shared library is built. `TC_FFI_footguns()` returns the enabled
switches as `TC_FFI_FOOTGUN_*` bits. The constants stay in the header in every build, and a request
for a footgun the library was built without returns `TC_FFI_UNSUPPORTED`.

[Footgun switches](footguns.md) lists the switches and the other pages.

## Turning a switch on

```sh
cmake -S . -B build -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_FOOTGUN_SHORT_TAGS=ON
```

## Short tags

Switch: `TC_FOOTGUN_SHORT_TAGS`, reported as `TC_FFI_FOOTGUN_SHORT_TAGS`.

Unlocks: MAC and AEAD tags under the ordinary minimum. The minimum depends on the algorithm, and
[Short tag lengths](footguns.md#short-tag-lengths) lists it. HMAC tags under 16 bytes need the
switch, and HMAC-SHA-384 and SHA-512 set a higher minimum.

AEAD calls take `TC_FFI_AEAD_SHORT`.

```c
#include <tiny_crypto/ffi.h>

int32_t tag4(TC_FFI_bytes key, TC_FFI_bytes message, TC_FFI_buffer tag)
{
  return TC_FFI_mac_generate(TC_FFI_HMAC_SHA256, TC_FFI_MAC_SHORT, key, message, tag);
}
```

Risk: An attacker forges a message by guessing its tag. A 4-byte tag passes one guess in 2^32, and a
system that accepts many attempts reaches that quickly. Short GCM tags also leak information about
the hash subkey (NIST SP 800-38D Appendix C, SP 800-107 Rev. 1 section 5.3.3).

Shipped targets that set it: None.

Instead: Send a full tag, or at least the ordinary minimum for the algorithm.

## One-key DES

Switch: `TC_FOOTGUN_SINGLE_DES`, reported as `TC_FFI_FOOTGUN_SINGLE_DES`.

Unlocks: DES with an 8-byte key: the cipher, CMAC and the KDF PRF.

```c
#include <tiny_crypto/ffi.h>

int32_t des_cmac(TC_FFI_bytes key, TC_FFI_bytes message, TC_FFI_buffer tag)
{
  return TC_FFI_mac_generate(TC_FFI_DES_CMAC, TC_FFI_MAC_DEFAULT, key, message, tag);
}
```

Risk: The key has 56 bits and exhaustive search recovers it (FIPS 46-3 is withdrawn, and NIST SP
800-67 Rev. 2 specifies only TDEA).

Shipped targets that set it: `desfire`, for the MIFARE DESFire protocol.

Instead: Use AES. Keep DES for cards whose protocol requires it.

## Weak DES keys

Switch: `TC_FOOTGUN_DES_WEAK_KEYS`, reported as `TC_FFI_FOOTGUN_DES_WEAK_KEYS`.

Unlocks: Acceptance of weak, semi-weak and degenerate DES and TDEA keys.

The ABI has no operation behind this switch. The native build is the only gate.

Risk: Encryption under a weak key is its own inverse, and semi-weak keys come in pairs that undo
each other. A TDEA bundle with equal adjacent components is single DES (NIST SP 800-67 Rev. 2
section 3.3.2).

Shipped targets that set it: `desfire`, whose cards ship with all-zero keys.

Instead: Generate random keys with distinct components and leave the rejection on.

## Raw RSA

Switch: `TC_FOOTGUN_RSA_RAW`, reported as `TC_FFI_FOOTGUN_RSA_RAW`.

Unlocks: The RSA public and private operations without padding.

```c
#include <tiny_crypto/ffi.h>

int32_t apply_public(TC_FFI_bytes modulus, TC_FFI_bytes exponent, TC_FFI_bytes input,
                     TC_FFI_buffer output, const TC_FFI_workspace* workspace)
{
  return TC_FFI_rsa_raw_public(modulus, exponent, input, output, workspace);
}
```

Risk: The primitive is deterministic and multiplicative. An attacker can combine signatures into a
forgery, test guesses of a plaintext and use a decryption oracle on related ciphertexts (RFC 8017
section 5 defines the primitives as parts of a scheme).

Shipped targets that set it: None.

Instead: Use RSA-PSS for signatures and RSA-OAEP for encryption, or PKCS #1 v1.5 where a standard
requires it.

## EAX'

Switch: `TC_FOOTGUN_EAX_PRIME`, reported as `TC_FFI_FOOTGUN_EAX_PRIME`.

Unlocks: ANSI C12.22 EAX' (EAX-prime).

Pass `TC_FFI_AES_EAX_PRIME` and `TC_FFI_AEAD_SHORT` to the AEAD calls.

Risk: The tag is fixed at 4 bytes, so one forgery attempt in 2^32 passes. Messages with a cleartext
of one block or less could be forged without the key (Minematsu, Lucks, Morita and Iwata, FSE 2013).
The library refuses those, and the tag stays short.

Shipped targets that set it: None.

Instead: Use AES-GCM, CCM or EAX with a 16-byte tag. Keep EAX' for ANSI C12.22 peers.

## CITE test identifiers

Switch: `TC_FOOTGUN_CITE_TEST_OIDS`, reported as `TC_FFI_FOOTGUN_CITE_TEST_OIDS`.

Unlocks: The CITE test identifiers in place of the production PIV identifiers.

The ABI has no operation behind this switch. The native build, with `TC_PIV_CITE_TEST_OIDS`, is the
only gate.

Risk: A production system built this way accepts test credentials and rejects production ones.

Shipped targets that set it: None.

Instead: Keep the production identifiers. Use a separate test build for CITE fixtures.

## Unsigned TWIC CHUID

Switch: `TC_FOOTGUN_UNSIGNED_CHUID`, reported as `TC_FFI_FOOTGUN_UNSIGNED_CHUID`.

Unlocks: Reading a TWIC unsigned CHUID on its own.

Pass `TC_FFI_CHUID_TWIC_UNSIGNED` to `TC_FFI_piv_chuid_read`.

Risk: Nothing authenticates the object. Anyone can write a card with any FASC-N and GUID (TWIC Part
2 v5 section 4.6.1).

Shipped targets that set it: None.

Instead: Validate the signed CHUID, or check the unsigned one against an authenticated Security
Object.

## Unchecked signing certificate

Switch: `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE`, reported as
`TC_FFI_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE`.

Unlocks: CMS verification that skips the signingCertificate comparison.

Pass `TC_FFI_CMS_SIGNING_CERTIFICATE_UNCHECKED` as the signing-certificate argument of the CMS,
credential, card check and key proof calls.

Risk: The signature verifies under any certificate for the same key. That certificate can name
another subject, usage, policy or validity period (RFC 2634 section 5.4, RFC 5035 section 3).

Shipped targets that set it: None.

Instead: Keep the comparison and supply the signer certificate. With the comparison on, a message
that carries signingCertificate or signingCertificateV2 and is verified with a key alone returns
unsupported, and so does an ESSCertID (SHA-1) identifier in a build without SHA-1.
