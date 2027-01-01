<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footguns in C and C++

C and C++ share one set of build switches, and the C++ wrappers follow the C declarations. A switch
removes declarations, so the caller fails to compile, or refuses an input at run time.

| Switch left off                            | Result                                                                                          |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `TC_FOOTGUN_SHORT_TAGS`                    | The `_short_tag` functions are undeclared.                                                      |
| `TC_FOOTGUN_SINGLE_DES`                    | 8-byte keys are refused at run time. Selecting single-DES CMAC or KDF stops the build.          |
| `TC_FOOTGUN_DES_WEAK_KEYS`                 | Weak keys are refused at run time. `TC_DES_REJECT_WEAK_KEYS=0` stops the build.                 |
| `TC_FOOTGUN_RSA_RAW`                       | `TC_RSA_raw_public` and `TC_RSA_raw_private` are undeclared. Selecting widths stops the build.  |
| `TC_FOOTGUN_EAX_PRIME`                     | The `TC_AES_EAX_PRIME_*` functions are undeclared. `TC_AES_ENABLE_EAX_PRIME=1` stops the build. |
| `TC_FOOTGUN_CITE_TEST_OIDS`                | `TC_PIV_CITE_TEST_OIDS=1` stops the build.                                                      |
| `TC_FOOTGUN_UNSIGNED_CHUID`                | `TC_CHUID_PROFILE_TWIC_UNSIGNED` stays declared, and reading with it fails at run time.         |
| `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` | `TC_CMS_SIGNING_CERTIFICATE_UNCHECKED` is undeclared.                                           |

[Footgun switches](footguns.md) lists the switches and the other pages.

## Turning a switch on

With CMake:

```sh
cmake -S . -B build -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_FOOTGUN_SHORT_TAGS=ON
```

When you compile the sources directly, define the macro for the library and for every file that
includes its headers:

```sh
cc -std=c99 -Isrc -DTC_FOOTGUN_SHORT_TAGS=1 -c src/aes_cmac.c
```

## Short tags

Switch: `TC_FOOTGUN_SHORT_TAGS` (CMake `TINY_CRYPTO_FOOTGUN_SHORT_TAGS`).

Unlocks: MAC and AEAD tags under the ordinary minimum. The minimum depends on the algorithm, and
[Short tag lengths](footguns.md#short-tag-lengths) lists it. HMAC tags under 16 bytes need the
switch, and HMAC-SHA-384 and SHA-512 set a higher minimum.

The gated functions end in `_short_tag`.

```c
#include <tiny_crypto/aes.h>

/* A protocol with a 4-byte CMAC field. */
int cmac4(TC_bytes key, TC_bytes message, uint8_t tag[4])
{
  const TC_buffer out = {tag, 4};
  return TC_AES_CMAC_short_tag(key, message, out) == TC_OK;
}
```

Risk: An attacker forges a message by guessing its tag. A 4-byte tag passes one guess in 2^32, and a
system that accepts many attempts reaches that quickly. Short GCM tags also leak information about
the hash subkey (NIST SP 800-38D Appendix C, SP 800-107 Rev. 1 section 5.3.3).

Shipped targets that set it: None.

Instead: Send a full tag, or at least the ordinary minimum for the algorithm.

## One-key DES

Switch: `TC_FOOTGUN_SINGLE_DES` (CMake `TINY_CRYPTO_FOOTGUN_SINGLE_DES`).

Unlocks: DES with an 8-byte key: the cipher, CMAC and the KDF PRF.

Without the switch an 8-byte key is rejected and the single-DES CMAC and KDF selectors stop the
build.

```c
#include <tiny_crypto/des.h>

int open_one_key(struct TC_DES_ctx* ctx, const uint8_t key[8])
{
  const TC_bytes bytes = {key, 8};
  return TC_DES_init(ctx, bytes) == TC_OK;
}
```

Risk: The key has 56 bits and exhaustive search recovers it (FIPS 46-3 is withdrawn, and NIST SP
800-67 Rev. 2 specifies only TDEA).

Shipped targets that set it: `desfire`, for the MIFARE DESFire protocol.

Instead: Use AES. Keep DES for cards whose protocol requires it.

## Weak DES keys

Switch: `TC_FOOTGUN_DES_WEAK_KEYS` (CMake `TINY_CRYPTO_FOOTGUN_DES_WEAK_KEYS`).

Unlocks: Acceptance of weak, semi-weak and degenerate DES and TDEA keys.

This switch adds no function. It changes which keys `TC_DES_init` and the other key loaders accept.

```c
#include <tiny_crypto/des.h>

/* The factory key of a DESFire card. Its two halves are equal. */
int open_factory_key(struct TC_DES_ctx* ctx)
{
  static const uint8_t key[16] = {0};
  const TC_bytes bytes = {key, sizeof key};
  return TC_DES_init(ctx, bytes) == TC_OK;
}
```

Risk: Encryption under a weak key is its own inverse, and semi-weak keys come in pairs that undo
each other. A TDEA bundle with equal adjacent components is single DES (NIST SP 800-67 Rev. 2
section 3.3.2).

Shipped targets that set it: `desfire`, whose cards ship with all-zero keys.

Instead: Generate random keys with distinct components and leave the rejection on.

## Raw RSA

Switch: `TC_FOOTGUN_RSA_RAW` (CMake `TINY_CRYPTO_FOOTGUN_RSA_RAW`).

Unlocks: The RSA public and private operations without padding.

```c
#include <tiny_crypto/rsa.h>

TC_RSA_result apply_public(const TC_RSA_public_key* key, TC_bytes input, TC_buffer output,
                           const TC_RSA_workspace* workspace, TC_work_budget* work)
{
  return TC_RSA_raw_public(key, input, output, workspace, work);
}
```

Risk: The primitive is deterministic and multiplicative. An attacker can combine signatures into a
forgery, test guesses of a plaintext and use a decryption oracle on related ciphertexts (RFC 8017
section 5 defines the primitives as parts of a scheme).

Shipped targets that set it: None.

Instead: Use RSA-PSS for signatures and RSA-OAEP for encryption, or PKCS #1 v1.5 where a standard
requires it.

## EAX'

Switch: `TC_FOOTGUN_EAX_PRIME` (CMake `TINY_CRYPTO_FOOTGUN_EAX_PRIME`).

Unlocks: ANSI C12.22 EAX' (EAX-prime).

```c
#include <tiny_crypto/aes.h>

int seal_c1222(TC_bytes key, TC_bytes cleartext, TC_bytes plaintext, TC_buffer ciphertext,
               uint8_t tag[4])
{
  const TC_buffer out = {tag, 4};
  return TC_AES_EAX_PRIME_encrypt(key, cleartext, plaintext, ciphertext, out) == TC_OK;
}
```

Risk: The tag is fixed at 4 bytes, so one forgery attempt in 2^32 passes. Messages with a cleartext
of one block or less could be forged without the key (Minematsu, Lucks, Morita and Iwata, FSE 2013).
The library refuses those, and the tag stays short.

Shipped targets that set it: None.

Instead: Use AES-GCM, CCM or EAX with a 16-byte tag. Keep EAX' for ANSI C12.22 peers.

## CITE test identifiers

Switch: `TC_FOOTGUN_CITE_TEST_OIDS` (CMake `TINY_CRYPTO_FOOTGUN_CITE_TEST_OIDS`) with
`TC_PIV_CITE_TEST_OIDS=1`.

Unlocks: The CITE test identifiers in place of the production PIV identifiers.

This switch adds no function. Set `TINY_CRYPTO_PIV_CITE_TEST_OIDS=ON` (or `TC_PIV_CITE_TEST_OIDS=1`)
beside it to replace the identifiers.

```c
#include <tiny_crypto/piv_oid.h>

/* Returns the role of a CITE test identifier in this build. */
TC_PIV_oid test_role(TC_bytes oid)
{
  return TC_PIV_oid_identify(oid, TC_PIV_OIDS_ONLY);
}
```

Risk: A production system built this way accepts test credentials and rejects production ones.

Shipped targets that set it: None.

Instead: Keep the production identifiers. Use a separate test build for CITE fixtures.

## Unsigned TWIC CHUID

Switch: `TC_FOOTGUN_UNSIGNED_CHUID` (CMake `TINY_CRYPTO_FOOTGUN_UNSIGNED_CHUID`).

Unlocks: Reading a TWIC unsigned CHUID on its own.

The profile value returns an error at run time when the switch is off.

```c
#include <tiny_crypto/piv_chuid.h>

TC_TLV_result read_unsigned(TC_bytes object, TC_PIV_CHUID* out)
{
  return TC_PIV_CHUID_read(object, TC_PIV_CHUID_CONTENTS, TC_CHUID_PROFILE_TWIC_UNSIGNED, out);
}
```

Risk: Nothing authenticates the object. Anyone can write a card with any FASC-N and GUID (TWIC Part
2 v5 section 4.6.1).

Shipped targets that set it: None.

Instead: Validate the signed CHUID, or check the unsigned one against an authenticated Security
Object.

## Unchecked signing certificate

Switch: `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` (CMake
`TINY_CRYPTO_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE`).

Unlocks: CMS verification that skips the signingCertificate comparison.

```c
#include <tiny_crypto/cms.h>

/* Only for an application that compares the attribute itself. */
void skip_certificate_comparison(TC_CMS_verification_policy* policy)
{
  policy->signing_certificate = TC_CMS_SIGNING_CERTIFICATE_UNCHECKED;
}
```

Risk: The signature verifies under any certificate for the same key. That certificate can name
another subject, usage, policy or validity period (RFC 2634 section 5.4, RFC 5035 section 3).

Shipped targets that set it: None.

Instead: Keep the comparison and supply the signer certificate. With the comparison on, a message
that carries signingCertificate or signingCertificateV2 and is verified with a key alone returns
unsupported, and so does an ESSCertID (SHA-1) identifier in a build without SHA-1.
