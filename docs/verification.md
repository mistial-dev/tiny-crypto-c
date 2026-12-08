<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Test vectors and CI verification

`test_vector_manifests` compares the SHA-256 digests of files under `tests/vectors/` with the
checked-in `SHA256SUMS` manifests. The tables list the suites that exercise those vectors and the
checks run in CI. [Run the tests locally](testing.md)

## Known-answer test corpora

### Symmetric ciphers and modes

| Corpus / standard                                                                                                                          | Location                      | Tests                                                                                                     | Scope                                                                                                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| [NIST CAVP AES](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (FIPS 197, SP 800-38A, SP 800-38C, SP 800-38D)  | `tests/vectors/aes/cavp/`     | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                                   | ECB, CBC, OFB, CCM, and GCM KAT, MMT, and Monte Carlo vectors across 128-, 192-, and 256-bit keys                                  |
| [NIST ACVP AES-CTR-1.0](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.38/gen-val/json-files/ACVP-AES-CTR-1.0) (SP 800-38A)          | `tests/vectors/aes/acvp_ctr/` | `test_aes_acvp_ctr`                                                                                       | 98 byte-aligned CTR AFT vectors: 32 AES-128, 33 AES-192, and 33 AES-256; 52 bit-granular vectors are outside the byte-oriented API |
| [NIST CAVP CMAC](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-38B)                                   | `tests/vectors/aes/cmac/`     | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                                   | AES-128, AES-192, and AES-256 CMAC generation and verification vectors                                                             |
| [NIST CAVP KWVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-38F)                                   | `tests/vectors/aes/kw/`       | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                                   | AES-KW and AES-KWP wrap and unwrap vectors across 128-, 192-, and 256-bit KEKs                                                     |
| Bellare-Rogaway-Wagner EAX paper and ANSI C12.22 EAX' worked examples                                                                      | `tests/vectors/aes/eax/`      | `test_aes`                                                                                                | AES-EAX and ANSI C12.22 EAX' authenticated encryption and verification vectors                                                     |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1` (RFC 5297, SP 800-38B/C/D/F)                                        | `tests/vectors/wycheproof/`   | `test_wycheproof_aead`, `test_wycheproof_keywrap`, `test_wycheproof_dynamic_cmac`                         | Positive and adversarial vectors for AES-GCM, AES-GMAC, AES-CCM, AES-EAX, AES-SIV, AES-CMAC, KW, KWP                               |
| [NIST CAVP TDES](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-67, SP 800-38A, SP 800-38B)            | `tests/vectors/des/`          | `test_des`, `test_des_fast`, `test_des_cmac_cavp`, `test_des_cmac_cavp_fast` (`TINY_CRYPTO_TEST_FULL=ON`) | TDEA ECB, CBC, OFB, CFB1/8/64 KAT/MMT/MCT, TDEA-CMAC, and edge-case vectors                                                        |
| ISO/IEC 9797-1:2011 Annex B and [ICAO Doc 9303 Part 11](https://www.icao.int/publications/pages/publication.aspx?docnum=9303) Appendix D.3 | `tests/vectors/des/iso9797/`  | `test_des`, `test_des_fast`                                                                               | ISO/IEC 9797-1 Algorithm 1 Annex B vectors, Algorithm 3 Retail MAC (Padding Method 2), and TDEA-CTR                                |

### Hashes, MACs, KDFs, and DRBGs

| Corpus / standard                                                                                                                                                      | Location                                                | Tests                                                                   | Scope                                                                                                                        |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| [NIST CAVP SHS and HMAC](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (FIPS 180-4, FIPS 198-1)                                           | `tests/vectors/hash/cavp/`                              | `test_hash` (`TINY_CRYPTO_TEST_FULL=ON`)                                | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 short/long/Monte Carlo messages and HMAC vectors                                   |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) HMAC and HKDF (RFC 2104, RFC 5869)                                                                               | `tests/vectors/wycheproof/`                             | `test_wycheproof_hmac`, `test_hkdf_wycheproof`                          | HMAC-SHA-1/224/256/384/512 and HKDF-SHA-1/256/384/512 positive and negative vectors                                          |
| [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321)                                                                                                                     | `tests/hash/md5.c`                                      | `test_md5`                                                              | RFC 1321 digests, 55/56/63/64/65/128/256-byte padding boundaries, and 1,000,000-byte streaming digest                        |
| [NIST ACVP KMAC-256](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-185) and [C2SP Wycheproof](https://github.com/C2SP/wycheproof) | `tests/vectors/kmac/`, `wycheproof/`                    | `test_kmac_acvp`, `test_kmac_acvp_table`, `test_wycheproof_kmac`        | Fixed-output KMAC256 generation and verification with and without customization strings                                      |
| [NIST CAVP KBKDFVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-108r1)                                                          | `tests/vectors/kdf/cavp/`                               | `test_kdf`, `test_kdf_192`, `test_kdf_256` (`TINY_CRYPTO_TEST_FULL=ON`) | Counter, feedback, and double-pipeline KBKDF over HMAC and CMAC PRFs                                                         |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) and [NIST ACVP HKDF](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56Cr1/r2)   | `tests/kdf/hkdf_test.c`, `tests/vectors/kdf/acvp_hkdf/` | `test_hkdf`, `test_hkdf_acvp`                                           | RFC and independent extract and expand vectors. ACVP combined derivation with SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512. |
| [NIST KAS 2014 and ACVP KDA OneStep](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56Cr1/r2)                                      | `tests/vectors/kda/`                                    | `test_sskdf`                                                            | One-step derivation with SHA-224, SHA-256, SHA-384, and SHA-512. Independent vectors cover SHA-1.                            |
| NXP AN10922                                                                                                                                                            | `tests/an10922/test.c`                                  | `test_an10922`                                                          | AES-128 and TDEA key diversification worked examples                                                                         |
| [NIST CAVP DRBGVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-90A)                                                             | `tests/vectors/drbg/cavp/`                              | `test_drbg_cavp`                                                        | Hash_DRBG, HMAC_DRBG, and CTR_DRBG across `no_reseed`, `pr_false`, and `pr_true` response files                              |

### Asymmetric cryptography

| Corpus / standard                                                                                               | Location                             | Tests                                                                                                                                                                                                                                           | Scope                                                                                                                                                                                                                      |
| --------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [NIST CAVP FIPS 186-4 ECDSA](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program)         | `tests/vectors/nist_dss/186-4ecdsa/` | `test_nist_dss_ec_0`, `test_nist_dss_ec_1`, `test_nist_dss_ecdsa_signatures_0`, `test_nist_dss_ecdsa_signatures_1`                                                                                                                              | P-192, P-256, and P-384 PKV, KeyPair, SigVer, and explicit-nonce SigGen (`SigGen.txt`) on native and byte limbs                                                                                                            |
| [NIST CAVP ECC CDH](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56A)     | `tests/vectors/nist_ecccdh/`         | `test_ec_0`, `test_ec_1`                                                                                                                                                                                                                        | P-192, P-256, and P-384 shared-secret derivation vectors on native and byte limbs                                                                                                                                          |
| [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) Appendix A                                                   | `tests/vectors/ec/rfc6979/`          | `test_ec_rfc6979`, `test_ec_rfc6979_corpus`                                                                                                                                                                                                     | All 40 deterministic ECDSA vectors in Appendix A.2.3 (P-192), A.2.5 (P-256), A.2.6 (P-384), and A.2.7 (P-521), across SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512                                                        |
| [NIST CAVP FIPS 186-3 RSA](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program)           | `tests/vectors/nist_dss/186-3rsa/`   | `test_nist_dss_rsa_signatures`, `test_nist_dss_rsa_generation`, `test_nist_dss_rsa_keygen_validation`                                                                                                                                           | RSA-1024/2048/3072/4096 PKCS#1 v1.5 and PSS signing, verification, and key-generation validation                                                                                                                           |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) EC, ECDSA, RSA, and Primality (RFC 8017, RFC 4055, SEC 1) | `tests/vectors/wycheproof/`          | `test_wycheproof_ec`, `test_wycheproof_ecdsa`, `test_wycheproof_rsa_signatures`, `test_wycheproof_rsa_pss_spki`, `test_wycheproof_rsa_generation`, `test_wycheproof_primality`, `test_wycheproof_primality_small`, `test_wycheproof_rsa_oaep_*` | ECDH (`asn` and `ecpoint`), ECDSA DER/P1363, RSA v1.5/PSS verify and sign, `id-RSASSA-PSS` DER SPKI decoding, RSA-OAEP decrypt, and Miller-Rabin primality across native, integrated, window, wide, and byte-limb backends |

### Encodings, Unicode, compression, and checksums

| Corpus / standard                                                                                                                                                   | Location                            | Tests                                                                                                     | Scope                                                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- | --------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| [Unicode 3.2.0](https://www.unicode.org/Public/3.2-Update/), [RFC 3454](https://www.rfc-editor.org/rfc/rfc3454), [RFC 4518](https://www.rfc-editor.org/rfc/rfc4518) | `tests/vectors/unicode/`            | `test_unicode_reference_data`, `test_unicode_normalization`, `test_unicode_oracle`, `test_unicode_tables` | Table generation reproducibility, all 17,000+ `NormalizationTest-3.2.0.txt` rows, and LDAP Stringprep          |
| [Mbed TLS v3.6.2](https://github.com/Mbed-TLS/mbedtls/blob/v3.6.2/tests/suites/test_suite_asn1parse.data) (ITU-T X.690)                                             | `tests/vectors/tlv/`                | `test_tlv_external_lengths`, `test_tlv_corpus`                                                            | ASN.1 DER length-encoding vectors and TLV tree framing across all vendored binary fixtures                     |
| [RFC 1951](https://www.rfc-editor.org/rfc/rfc1951), [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)                                                              | `tests/gzip/`, `tests/vectors/piv/` | `test_inflate`, `test_gzip_decode`, `test_gzip_corpus`, `test_gzip_differential`                          | DEFLATE/GZIP unit vectors, differential checks against Python `zlib`, and captured PIV compressed certificates |
| IEEE 802.3 CRC-32 and ISO/IEC 14443-3 Annex B (CRC_A, CRC_B)                                                                                                        | `tests/crc/test.c`                  | `test_crc`                                                                                                | Standard check values, Annex B worked frames, and incremental splitting                                        |

### X.509, CRL, OCSP, CMS, and smart-card credentials

| Corpus / standard                                                                                                                                                                  | Location                         | Tests                                                                                                                         | Scope                                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [NIST PKITS](https://csrc.nist.gov/projects/pki-testing) (RFC 5280)                                                                                                                | `tests/vectors/x509/nist/pkits/` | `test_x509_pkits_corpus`, `test_x509_corpus`, `test_x509_crl_corpus`                                                          | 223 end-entity fixtures, 35 policy variants, and two delegated CRL signer variants. The runner asserts documented unsupported outcomes, including two positive DSA cases. |
| [x509-limbo](https://github.com/C2SP/x509-limbo) and [BetterTLS](https://github.com/Netflix/bettertls) (RFC 5280)                                                                  | `tests/vectors/x509/limbo/`      | `test_x509_path_corpus`                                                                                                       | All 421 pinned cases (221 `limbo-core.json` + 200 `limbo-bettertls-sample.json`) with reviewed verdicts                                                                   |
| Synthetic X.509 chains, violations, extensions, fields, CRLs, and malformed DER                                                                                                    | `tests/vectors/x509/synthetic/`  | `test_x509_path_corpus`, `test_x509_malformed`, `test_x509_corpus`, `test_x509_crl_corpus`                                    | All 22 `path_violations` chain scenarios, malformed DER rejections, and CRL schema checks                                                                                 |
| Real-world X.509, CRL, OCSP, and CMS collections (NIST PDTS, `x509tests_2001`, DoD `.p7b`, FPKI `.p7c`/CRL, ICAM, SD 33, eID CSCA/TLS, CT, Let's Encrypt, web, Chrome/Mozilla/NSS) | `tests/vectors/x509/`            | `test_x509_corpus`, `test_x509_crl_corpus`, `test_x509_ocsp_sd33`, `test_x509_ocsp_icam`, `test_piv_corpus`                   | 3,000+ DER/PEM certificates, 431 reference CRLs, OCSP responses, and 11 CMS SignedData bundles                                                                            |
| GSA ICAM PIV test cards and NIST SP 800-73-5 / SP 800-76-2 / SD 33 captures                                                                                                        | `tests/vectors/piv/`             | `test_piv_corpus`, `test_cms_corpus`, `test_piv_certificate_corpus`, `test_example_piv_inspect*`, `test_sm_primitives_corpus` | 55 ICAM cards and 10 SD 33 cards: CVCs, CHUIDs, Printed Information, CCC, Discovery, CMS, biometrics, SM/VCI replay                                                       |
| TSA TWIC Legacy and NEXGEN synthetic fixtures (TWIC Part 2 v5, ANSI AAMVA)                                                                                                         | `tests/vectors/twic/synthetic/`  | `test_twic_synthetic_fixture`, `test_twic_synthetic_validation`, `test_twic_ccl`, `test_aamva`                                | Legacy and NEXGEN CHUIDs, TPK, CCL, private-object encryption, and AAMVA barcode payloads                                                                                 |
| BSI TR-03110 EAC CVCs (eID testbeds and generated malformed suite)                                                                                                                 | `tests/vectors/eac/cvc/`         | `test_eac_schema`, `test_eac_cvc`, `test_eac_corpus`                                                                          | 99+ CVCs, 54 malformed variants, contextual field/signature widths, and public-key encodings                                                                              |

The PKITS runner also checks path verdicts for 35 non-default policy settings
from sections 4.8 through 4.12, including initial policy sets with multiple OIDs,
explicit policy, mapping inhibition, and anyPolicy inhibition.

The PKITS runner checks the encoded issuer names for indirect CRL fixtures with an explicit
`cRLIssuer`. The supplied CRLs omit the named issuers in 4.14.26 and 4.14.35. In 4.14.27,
the supplied CRL matches the named issuer and has no indirect issuing distribution point.
Case 4.14.30 checks the NIST valid-path result. The authenticated indirect CRL covers both
the delegated signer and the target. See [path revocation](x509-revocation.md).

## Rust vector replay

Run the Cargo integration tests to replay the checked-in vectors through the
safe Rust APIs. [Rust test commands](rust-testing.md#run-the-extended-tests)

| Coverage                | Rust test targets                                                                                           | Examples from the shared corpora                                                                                                |
| ----------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Ciphers and MACs        | `native_vectors`, `aes_mode_vectors`, `cmac_vectors`, `des_vectors`                                         | NIST AES block and mode tests, AES-CTR, CMAC, KW/KWP, CAVP TDEA known answers and multi-block tests, and Wycheproof AES vectors |
| Hashes, KDFs, and DRBGs | `native_vectors`, `hmac_wycheproof`, `hkdf_vectors`, `kdf_vectors`, `kmac_vectors`, `drbg_vectors`          | NIST SHA, HMAC, HKDF, KBKDF, KMAC256, and DRBG vectors, plus Wycheproof HMAC, HKDF, and KMAC256                                 |
| Public-key operations   | `ec_vectors`, `ecdsa_wycheproof`, `rsa_cavp`, `rsa_oaep`                                                    | NIST ECDH, ECDSA and RSA signatures, plus Wycheproof ECDH, ECDSA, RSA signatures and RSA-OAEP decryption                        |
| Certificates and cards  | `x509_trust`, `cms_trust`, `piv_federal_authentication`, `twic_legacy_replay`, `twic_nexgen_authentication` | NIST PKITS revocation, SD 33 contact and protected-response replay, and synthetic TWIC evidence and proofs                      |

The AES mode tests run the 316-case Wycheproof GCM set at 128, 192, and 256
bits. They cover one-shot and streaming seal, opening into a buffer and in
place, and cleanup on tag failure. The same test target runs 552 Wycheproof
CCM cases, 240 Wycheproof EAX cases, and 6,000 CAVP KW and KWP vectors across
all three key sizes.

The ECDH replay checks 2,804 Wycheproof cases using SEC1 points and X.509
public keys for P-256 and P-384. ECDSA checks 8,092 SHA-2, SHA-3, and SHAKE
cases in DER and P1363 formats across P-192, P-256, and P-384. The optional
replay uses Python 3 and the native runner's test-only prehash helper for
SHA-3 and SHAKE. It counts skipped files for unsupported curves.

The RSA Wycheproof replay checks 5,090 PKCS #1 v1.5 and PSS verification
cases and 126 PKCS #1 v1.5 signing cases. PSS uses the vector's MGF1 digest
and salt length. Strict PKCS #1 v1.5 verification rejects the 10 vectors
whose `DigestInfo` omits the required NULL parameter.

The native suite also covers TDEA Monte Carlo, internal primality tests, Unicode table
generation, and alternative arithmetic backends. The Rust selector checks independently
exercise individual operations and verify which symbols their native archives contain.

## CI verification

The [CI workflow](../.github/workflows/ci.yml) runs fast checks on pushes and pull requests
targeting `master`. To test a release candidate before tagging it, open **Actions → CI →
Run workflow**, select the candidate branch, and enable `pre_release`. Pushing a `v*` tag
also runs the pre-release checks. Both paths finish with the single `Release gate` job.
Publish only after that job succeeds for the exact commit or tag being released.

### Push and pull-request checks

- Build C and C++ on Linux with GCC and Clang, on macOS with Apple Clang, and on Windows
  with MSVC. Run CTest with warnings treated as errors in the build and with the
  `extended` label excluded from the test run.
- Test the installed FFI with Python, Rust and .NET on all three host platforms. Run
  Rust unit tests, rustdoc, lint and package checks, and representative feature-selection
  tests on Rust 1.85.
- Build the ESP32-P4 examples and check the linked AES-128 encrypt-only probes for the
  RP2040 and RP2350 Arm. Replay parser regression fixtures and check repository formatting.

### Pre-release checks

- Run the [full native suites](../.github/workflows/full-tests.yml), including CAVP,
  Wycheproof, extended CTest cases, and the sanitizer configurations. The C host jobs
  also run extended tests on macOS and Windows.
- Replay the Rust vector corpus on Linux, macOS and Windows. Run the native selector
  matrices, check archive exports for isolated and mixed AES profiles and representative
  RSA operation and hash pairs, and inspect the linked Arm and Hazard3 probes.
- Run the Unicode and AVR checks, PlatformIO examples, embedded resource budgets,
  and seeded parser fuzz campaigns.

See [Running the tests](testing.md) for the local commands.

### Repository invariant tests

The host suites also execute repository-level structural checks. These checks
run routinely, except `test_application_targets`, which runs in the pre-release
suite because it builds every application profile.

- `test_heap_free`: verifies no library object links `malloc`, `calloc`, `realloc`, or `free`.
- `test_minimal_core`: verifies an all-features-off build links only `src/common.c`.
- `test_option_names` and `test_feature_registry`: validate `cmake/features.json` against
  `src/tiny_crypto/config.h` and all CMake option definitions.
- `test_argument_order` and `test_no_wall_clock`: check public API conventions and prohibit
  wall-clock calls in library sources.
- `test_doc_sync`: verifies every documented identifier, relative link, heading anchor, struct
  initializer, call arity, option table row, and 100-column prose wrap. With compilers configured,
  it also compiles self-contained C and C++ examples.
- `test_application_targets`: configures, builds with `-Werror`, and runs consumer checks for
  `full`, `piv`, `twic`, `desfire`, and `mrtd` across `micro`, `mini`, and `desktop` profiles.
