<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Footgun switches

A footgun is an operation that is actively dangerous. Each one has its own switch, off unless the
build turns it on. Turn on the single switch a protocol requires.

| Switch                                     | Unlocks                                                               | Shipped target |
| ------------------------------------------ | --------------------------------------------------------------------- | -------------- |
| `TC_FOOTGUN_SHORT_TAGS`                    | MAC and AEAD tags under the [ordinary minimum](#short-tag-lengths).   | None           |
| `TC_FOOTGUN_SINGLE_DES`                    | DES with an 8-byte key: the cipher, CMAC and the KDF PRF.             | `desfire`      |
| `TC_FOOTGUN_DES_WEAK_KEYS`                 | Acceptance of weak, semi-weak and degenerate DES and TDEA keys.       | `desfire`      |
| `TC_FOOTGUN_RSA_RAW`                       | The RSA public and private operations without padding.                | None           |
| `TC_FOOTGUN_EAX_PRIME`                     | ANSI C12.22 EAX' (EAX-prime).                                         | None           |
| `TC_FOOTGUN_CITE_TEST_OIDS`                | The CITE test identifiers in place of the production PIV identifiers. | None           |
| `TC_FOOTGUN_UNSIGNED_CHUID`                | Reading a TWIC unsigned CHUID on its own.                             | None           |
| `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` | CMS verification that skips the signingCertificate comparison.        | None           |

## Short tag lengths

The ordinary operations and `TC_FOOTGUN_SHORT_TAGS` divide the tag lengths, in bytes, as follows.
This is the default configuration. [Tag lengths](api.md#tag-lengths) gives the formulas for a build
that raises `TC_MIN_TAG_LEN` or changes `TC_HMAC_MIN_TAG_LEN`.

| Algorithm                 | Ordinary operations   | Need `TC_FOOTGUN_SHORT_TAGS` |
| ------------------------- | --------------------- | ---------------------------- |
| HMAC-SHA-1, SHA-224, -256 | 16 to the digest size | 4 to 15                      |
| HMAC-SHA-384              | 24 to 48              | 4 to 23                      |
| HMAC-SHA-512              | 32 to 64              | 4 to 31                      |
| KMAC256                   | 8 or more             | 4 to 7                       |
| AES-CMAC                  | 8 to 16               | 1 to 7                       |
| DES and TDEA CMAC         | 8                     | 1 to 7                       |
| ISO 9797-1                | 8                     | 4 to 7                       |
| AES-GCM                   | 8 and 12 to 16        | 4                            |
| AES-CCM                   | 8, 10, 12, 14 and 16  | 4 and 6                      |
| AES-EAX                   | 8 to 16               | 4 to 7                       |

Other lengths are rejected with or without the switch. EAX' has a fixed 4-byte tag and its own
switch, `TC_FOOTGUN_EAX_PRIME`.

## Pages by language

- [C and C++](footguns-c.md)
- [Safe Rust and the sys crate](footguns-rust.md)
- [Rust host crate](footguns-rust-host.md)
- [Python](footguns-python.md)
- [.NET](footguns-dotnet.md)
- [C host ABI](footguns-ffi.md)

Deprecated and transitional algorithms need no switch. The [class
table](configuration.md#footgun-switches-and-algorithm-classes) lists all three classes.
