<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Changelog

## 5.0.0

This release changes parts of the C, C++, safe Rust, Python and .NET APIs, the EAX' and SCP02
R-MAC wire behavior, and the host ABI, which is now version 5. Rebuild every client. See
[Migrating to 5.0](docs/migration-5.0.md).

### Security

- One-shot AES AEAD calls reject an output span that wraps the address space before writing.
- `TC_AES_EAX_PRIME_decrypt` accepted forgeries made without the key when the cleartext was one
  block or less, the published attack on EAX' (Minematsu, Lucks, Morita and Iwata, FSE 2013).
  Encrypt and decrypt now refuse a cleartext of 16 bytes or fewer and write no output. The C, C++,
  safe Rust and host bindings report it as an argument error.
- Operations that are actively dangerous are footguns, compiled out unless their own switch is set:
  MAC and AEAD tags below 8 bytes (`TC_FOOTGUN_SHORT_TAGS`), one-key DES
  (`TC_FOOTGUN_SINGLE_DES`), accepting weak or degenerate DES keys (`TC_FOOTGUN_DES_WEAK_KEYS`),
  raw RSA (`TC_FOOTGUN_RSA_RAW`), EAX' (`TC_FOOTGUN_EAX_PRIME`), CITE test OIDs
  (`TC_FOOTGUN_CITE_TEST_OIDS`), unsigned TWIC CHUIDs (`TC_FOOTGUN_UNSIGNED_CHUID`) and CMS
  verification without the signing-certificate comparison
  (`TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE`). The `desfire` target turns on the two DES switches.
  See [Footgun switches](docs/footguns.md).
- Weak, semi-weak and degenerate DES and TDEA keys are rejected by default.

### Changed

- Public declarations and binding documentation label every footgun, deprecated and transitional
  algorithm. Deprecated and transitional algorithms need no switch.
- Rust's signing-certificate opt-out is additive. The feature
  `footgun-unchecked-signing-certificate` adds
  `VerificationPolicy::with_unchecked_signing_certificate` in safe Rust and methods with
  `unchecked_signing_certificate` in their names in the host crate, in place of the
  `allow_unchecked_signing_certificate` fields and arguments. Safe Rust's `VerificationPolicy` is
  `#[non_exhaustive]`: build it from `default()` and assign fields.
- GCM accepts 8-byte tags through the ordinary entry points, with the SP 800-38D Appendix C packet
  limit. The `_short_tag` forms exist only with `TC_FOOTGUN_SHORT_TAGS` and take 4-byte GCM tags.
- Python moves footgun operations to `tiny_crypto.footguns` and warns with `DeprecationWarning` when
  a deprecated algorithm is selected. `Crypto.rsa_raw_public` and the `short_tag` keywords are
  gone. .NET marks footguns `[Experimental]` (`TCFG00x`), moves the `shortTag` parameters to
  `Footguns` and marks deprecated members `[Obsolete]` (`TCDEP00x`). The safe Rust, sys and host
  crates declare one Cargo feature per footgun.
- The host ABI adds `TC_FFI_footguns()`. Footgun requests to a library without the switch return
  `TC_FFI_UNSUPPORTED`. The ABI version stays 5.
- `TC_FFI_ABI_VERSION` is 5 and advances separately from the release major. The shared library is
  named for it (`libtiny-crypto-c-ffi.so.5` or `.5.dylib`), so a client linked against ABI 4 fails
  to load. Exported functions take readable data as `TC_FFI_bytes` and writable data as the new
  `TC_FFI_buffer`. `TC_FFI_LAYOUT_BUFFER` identifies the record.
- Host validation, card check, inventory, path, CRL target and OCSP request calls take
  `size_t* work`, and the two key proof calls also take `uint32_t* proof_work`. Each counter holds
  the remaining budget after success and after failure. The Rust host charges the `ParseLimits`,
  `Trust`, `Policy`, `OcspPolicy`, `Plan` and `ProofPlan` values the caller passes by `&mut`.
- Host statuses follow one policy. A short output or an exhausted KBKDF counter returns
  `TC_FFI_LIMIT`, a cleared or wrong-state object `TC_FFI_STATE` and a failed entropy callback
  `TC_FFI_ENTROPY`. Rejected AEAD nonce, tag or AAD lengths and overlap return `TC_FFI_ARGUMENT`,
  and a live GCM stream stays usable.
- A host call on well-formed storage that holds no live object returns `TC_FFI_STATE`. That covers
  zeroed, cleared, finished and aborted storage, storage holding another kind of object, and a
  secure channel session in the wrong role or phase. `TC_FFI_ARGUMENT` now means a faulty argument:
  a null, misaligned, short or overlapping workspace, or an unknown selector. Rejected data stays
  `TC_FFI_INVALID`. `TC_FFI_apdu_channel_clear` accepts storage without a channel. Python raises
  its status error with `Status.STATE` and .NET raises `InvalidOperationException`.
- Host TDEA sessions work only at the address where they were initialized. A copied or moved
  SCP01 or SCP02 session returns `TC_FFI_STATE`.
- Host store, index and import `init` calls refuse storage that already holds one and return
  `TC_FFI_STATE`. Clear or zero the storage first.
- AES-EAX tags have a floor of 4 bytes. The short-tag entry points return an argument error for 1
  to 3 bytes in C, C++, safe Rust, the host ABI, Python and .NET.
- Safe Rust SCP01, SCP02 and SCP03 `activate_over` and `external_authenticate`, and the SCP11
  `activate`, `activate_host` and `activate_card` methods, return `TransitionError`. A refusal
  before anything is sent returns the handshake stage with its keys in `Rejected`.
- `TC_FFI_x509_path_check` returns `TC_FFI_ARGUMENT` for exception or unknown bits in `flags`.
  Exceptions go in `trust->path_flags`. OCSP verification rejects policy processing bits there.
- The Rust host adapters report transport, key and peer checks as `Result<(), Error>`, share one
  `Error` type and require `Send` authorization callbacks. APDU channels and PIV links take the same
  transport shape, and `twic_ccl` store `acquire` returns `None` before the first publication.
  `cms::SignedData` records its `encoding`, and `check_digest_algorithm` applies it, so BER framing
  in data read as DER is rejected.
- `TC_PIV_catalog_at` and `TC_PIV_catalog_find` are replaced by `TC_PIV_catalog_get` and
  `TC_PIV_catalog_lookup`, which copy an entry into caller storage. `TC_PIV_object` embeds its
  entry. The C++ wrappers and the safe Rust `Entry` follow.
- EAX' clears the top bit of counter bytes 12 and 14, takes the last four bytes of the CMAC' sum in
  order and tags an empty message with the header MAC alone (ANSI C12.22). Ciphertext and tags from
  4.0 EAX' fail to verify.
- SCP02 `BEGIN R-MAC SESSION` succeeds with `9000` alone. `TC_SCP02_begin_rmac` adds the command
  pair to the MAC chain, and response protection starts with the next command (GPCS 2.3.1 sections
  E.4.5 and E.5.3.6).
- SCP01 and SCP02 report a call in the wrong role or phase as `TC_SCP_INVALID`. OSDP reports a
  failed AES key setup as `TC_OSDP_SC_ERROR`. `TC_SCP03_session_keys_clear` wipes the three key
  buffers and keeps them bound. C++ `SCP03SessionKeys::clear` also releases the wrapper's binding,
  so `init` can follow it.
- Path validation returns `ERROR` for unknown `key_usage` bits,
  `REQUIRE_EXTENDED_KEY_USAGE` without a purpose and both SCP11 roles at once.
- DSA with SHA-1 follows the SHA-1 rule. It is `INVALID` unless `TC_X509_PATH_ALLOW_SHA1` is set,
  where 4.0 reported `UNSUPPORTED`.
- A CMSVersion above 32 bits is `INVALID`. An oversized CRL version is `INVALID`, an oversized
  trust anchor version `UNSUPPORTED` and an oversized LDS number out of range.
- `TC_CMS_signed_data` carries the `envelope` framing that read it, and
  `TC_CMS_digest_algorithms_check` parses `digestAlgorithms` under it. A zeroed value selects DER.
- `TC_PIV_CARD_CHECKS_MAX` must be at least 52, the entries a full card needs.
  `TC_PIV_SM_CARD_CVC_MAX_BYTES` is 276, so a CS7 card CVC with a maximal signature is accepted
  (SP 800-73-5 Part 2). The key response and peer buffers grow by one byte with it.
- `TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK` is 33,792, which funds P-521 verification. A 16-bit
  target lowers `signature_work` to the widest curve it accepts.
- The PIV card check records `NOT_CHECKABLE/NO_EVIDENCE` for a CCC or Printed Information object
  that the Security Object omits, adds a `REVOCATION` entry for each evaluated biometric signer and
  adds no entry for an absent optional object. `TC_PIV_card_prove_keys` returns `TC_PIV_LIMIT`
  before sending a command when the report lacks room, and leaves the report unchanged.
- TWIC content signer and card authentication checks accept the PIV and TWIC purpose OIDs that
  TSA TWIC Part 2 v5 section 6 pairs. A nonempty content signer purpose is still required exactly.
  `TC_PIV_CHUID_report.twic_reader_policy` carries the policy to the biometric and security
  validators. Composed validators accept TWIC profiles only with `TC_ENABLE_TWIC`.
- C and safe Rust CHUID, Security Object and biometric validation share one set of card profile
  rules. The C biometric validator reports an encrypted CBEFF record as `UNSUPPORTED` before it
  reads the record.
- C++ `get_c_ctx` is now `native`, which returns a pointer. `twic::uuid_match` writes `int`, and
  `twic::privacy_key` is a class that wipes its key and cannot be copied. The security object
  operations moved to `tiny_crypto::validation`, and `piv::sm_peer_matches` and
  `piv::sm_ciphertext_size` are the `PIVSM` members `peer_matches` and `ciphertext_size`.
- C++ Blowfish, LRP and DRBG `random_source` results are `[[nodiscard]]`, also on MSVC C++17.
  `TLVReader::init` rejects temporary arrays.
- Safe Rust keys borrow their bytes, so constructors such as `Aes128::new` take `&[u8; N]`. GCM,
  CCM and EAX open calls take the expected `TagLength`, and short tags need the `_short_tag` forms
  (NIST SP 800-38D section 5.2.1.2).
- Safe Rust and Rust host yes-or-no security checks return `Verdict`, so a dropped answer is a
  compiler warning. This covers certificate times, name matching, content digests, card
  identifiers, printed expiration, LDS group digests, session peers, card report acceptance, tag
  comparison, the FIPS exponent range and TWIC list freshness. TWIC canceled card list lookups
  return `Listing`. Safe Rust path, CRL and OCSP results are `must_use`.
- Safe Rust bounded operations take `&mut WorkBudget`, which replaces the `&mut usize` work
  parameters, the 32-bit public-key budget and the separate gzip and LDS budgets. The type is no
  longer `Copy`, work queries return `usize`, `SignatureBudget` is another name for it, and
  public-key operations need a `usize` of at least 32 bits.
- Safe Rust SCP01 and SCP02 use `apdu::Command`, `apdu::Response` and `SecurityLevel`.
  `TransitionError` converts to `Error` only through `into_error`, and a request refused before
  processing keeps the session stage.
- Safe Rust SCP11 `authorizations` and `authorization_rules` return `None` for a certificate without
  BF20, so callers can tell it from an empty BF20, which grants nothing.
- Safe Rust entropy sources and card policy callbacks must be `Send`. Short-tag MAC methods are
  `authenticate_short_tag` and `verify_short_tag`. `catalog::Entry::tag()` replaces the `tag` field.
  `card_report::Report::from_native` and `validation::Workspace::credential` are private.
- Safe Rust `apdu::Channel` reports transport failures as `Error::Io`, and safe Rust reports length
  and order mistakes in AEAD and other primitives as `Error::Limit` or `Error::Argument`.
- Python is the `tiny_crypto` package. The earlier `tiny_crypto_scp03`, `tiny_crypto_scp11`,
  `tiny_crypto_scp_tdea` and `tiny_crypto_osdp` names remain as aliases.
- Python raises `TypeError` for a plain integer where an enum is declared and `ValueError` for
  rejected lengths, malformed responses and a malformed key passed to `rsa_cost`.
  `NotImplementedError` is kept for a valid key width that the build omits. SCP TDEA `begin_*` calls
  name their first parameter `configuration`. Publishing a TWIC list against an old revision raises
  `StaleRevisionError`. `cms_digest_algorithms_check` parses DER unless `profile` selects BER.
- .NET `ApduTransmit` writes the response into a span and returns its length. Statuses, security
  levels, catalog flags and trust anchor fields are enums, and `ValidationTrust` is a record.
- .NET reports short destinations, bad request values and rejected RSA keys with argument or
  cryptographic exceptions, exhausted limits with `OverflowException`, and overlapping calls on one
  stateful object with `InvalidOperationException`. A short SCP11 response, receipt or KBKDF fixed
  input destination raises `ArgumentException`. Python and .NET secure channels raise standard types
  for argument and limit errors.
- The credential workflow and TWIC authentication examples require CRL evidence for the card path
  unless the request accepts unchecked revocation. `twic_authenticate` needs `--card-crl` or
  `--chuid-crl`, and `--allow-rsa1024-signer` covers content signer paths. `credential_validate`
  reports a card path without CRL evidence as unavailable, and the credential workflow reports an
  unavailable CCL freshness result the same way.
- `tools/generate_des_vectors.py` and the vector drift check need `cryptography`, which replaces the
  `pycryptodome` fallback.
- The `tiny-crypto-dotnet` CI artifacts hold one folder of managed files for each .NET version.

### Added

- Optional hardware hooks for AES, AES-CCM, SHA-256, SHA-512, HMAC, ECDH and ECDSA verification,
  with software fallback, and adapters for STM32WB55 AES1, RP2350 SHA-256 and TRNG and nRF52840
  CryptoCell. See [hardware acceleration](docs/hardware-acceleration.md).
- `TC_APDU_proprietary_command_size`, and C++ array overloads and `native` accessors.
- `TC_VALIDATION_ARENA_BYTES` and `TC_VALIDATION_ARENA_BYTES_OF` size a validation arena at compile
  time, from counts or the `TC_VALIDATION_*_CAPACITY` preset lists. Safe Rust adds the const
  `validation::Profile::storage_len` for static storage.
- The host ABI takes card check evidence (`TC_FFI_piv_card_check_evidence` and
  `TC_FFI_piv_inventory_prove_evidence`), TrustAnchorList anchors (`TC_FFI_TRUST_ANCHOR_LISTS`),
  policy processing bits and the CMS envelope (`TC_FFI_cms_digest_algorithms_check_envelope`).
  Python and .NET expose them, with typed path flags. The Rust host takes card check evidence in
  `Inventory::check_with_evidence` and `Link::prove_keys_with_evidence`.
- Python, .NET and the Rust host check a `digestAlgorithms` SET held on its own with
  `cms_digest_algorithm_set_check`, `CmsSignedData.CheckDigestAlgorithmSet` and
  `cms::check_digest_algorithm_set`.
- The `tiny-crypto-host` crate packages the Rust host client with safe wrappers and examples.
- Safe Rust verifies EdDSA and ML-DSA CMS signers, verifies tags from streaming MAC states, starts
  SCP11 messaging from derived keys, exposes data encryption keys, receipts and APDU command fields,
  exchanges SCP01 and SCP02 over an APDU channel, and places large Blowfish and X.509 verifier state
  in caller storage. Public types have an opaque `Debug` form, and caller-owned state is `Send`.
- The Rust build takes `[hardware]` providers and more `[tuning]` keys, and the raw crate binds
  every public constant.
- Python accepts any contiguous byte buffer for consumed secrets and adds `_into` forms for HKDF,
  unwrap, AEAD and SIV open, RSA private operations and key generation. It ships type annotations
  and adds `TinyCryptoError`, `NativeError`, card status and refusal errors and `close` on stores
  and path workspaces.
- .NET adds `NativeLibraryLocation.Use`, card status and refusal exceptions, nullable annotations
  and AOT analysis.
- Runnable Python and .NET examples, and safe Rust examples for X.509 paths, CMS signers, PIV CHUIDs
  and SCP03.
- `OpenPhysical.TinyCryptoNet` includes assemblies for .NET 9, 10 and 11 beside .NET 8. Building all
  four from source needs the .NET 11 SDK. An older SDK builds the versions it supports.

### Fixed

- Standalone CHUID authentication accepts a TWIC signed CHUID in Rust selections that have the
  TWIC certificate profile without PIV credential validation. It returned an argument error.
- A host SCP01 or SCP02 session copied to other storage kept using the scratch of the original,
  and a card cryptogram on the copy succeeded. The copy is now refused.
- A second host store `init` over a live store dropped slots that readers still held. It is now
  refused.
- The safe Rust GCM, CCM and EAX tag types slice their 16-byte storage through a clamp, so a
  build for a small target links no integer formatting for a bounds panic. The mixed GCM link
  probe shrank by about 2.3 KB on RV32 and Cortex-M.
- Security: MD2, MD4 and MD5 signatures are `INVALID` before the signature provider runs, under
  every flag. RFC 6149, RFC 6150 and RFC 6151.
- Security: an authenticated CRL revocation, or CRL evidence that blocks a good result, overrides an
  OCSP good answer. A skipped OCSP entry that says revoked or unknown makes the response
  `UNSUPPORTED`. RFC 6960.
- Security: a cached CRL signer node that relied on an uncovered path member is reported that way
  when reused.
- Security: a trust anchor whose extension lists hold a `keyUsage` without `keyCertSign` is
  `INVALID`. Under `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS`, a DNS name constraint of a lone period
  used to match every name, and wildcard names are now `INVALID` against it. RFC 5280 sections
  4.2.1.3 and 4.2.1.10.
- Security: a rejected RSA-PSS call used to wipe past the end of a short workspace and now leaves
  it unchanged. A unit RSA factor is `INVALID` before CRT derivation can divide by zero.
- Security: the PIV card check requires each object's value to be the value of its encoding, so
  the Security Object digest and the parsers read the same bytes. It also checks every evidence
  span against the writable ranges.
- Security: safe Rust clears a response window before lending it to a transport, keeps a TWIC list
  image borrowed for the life of its store, wipes temporary key copies and clears failed biometric
  decryptions.
- Security: Python leaves APDU data and SCP03 keys out of `repr` and refuses a DRBG in a forked
  process. .NET pins the PIV inventory pool so disposal wipes its only copy.
- Security: card utilities read secrets and random bytes without stdio buffers. `piv_inspect`
  rejects a card whose TWIC application fails to select or check. An SCP03 card compares the
  `EXTERNAL AUTHENTICATE` cryptogram and MAC before reporting either failure.
- An unparseable signer candidate is passed over, and a CRL whose issuer cannot be hashed is
  compared with every scope while the others stay indexed. A name attribute type without a matching
  rule, such as organizationIdentifier, is hashed by its type, so CRLs from those issuers stay
  indexed.
- CMS compares message signatures in `cmsAlgorithmProtection` for EdDSA and ML-DSA signers and reads
  protected digests under the attribute profile. A malformed ESS serial number is `INVALID`, and an
  empty certification path is an error before revocation checks. RFC 6211 and RFC 5035.
- CRL target collection walks indefinite-length certificate sets and reports limits from signed
  objects. In builds without the legacy CHUID option it reads the PIV application CHUID in the
  current PIV form. A CHUID that carries the SP 800-73-2 key map needs the legacy option.
- OCSP keeps `LIMIT` statuses, and request encoding rejects a workspace array that overlaps an
  argument. A failed CRL plan stops at the first target.
- A corrected `6CXX` step honors the channel's response limit. An SCP02 session survives a caller
  argument or capacity error in the unprotect calls. SCP01 and SCP02 card command unprotect accepts
  a short APDU with its Le byte, which 4.0 answered by ending the session.
- Safe Rust secure channel exchanges check the APDU channel's remaining exchanges and command limit
  before protecting the command, so a command the channel cannot send leaves the SCP01, SCP02, SCP03
  or SCP11 session usable.
- RSA work budgets are computed in 32 bits, so AVR key validation succeeds, and anchor path lengths
  saturate on 16-bit targets. The `full` target compiles for AVR without warnings.
- Security: the Rust host client checks the library's ABI version and record layouts before any
  safe call reaches it. A library built from another revision returns an error in place of
  undefined behavior.
- A Rust host PIV transport that panics with a payload whose `Drop` also panics fails the
  exchange, and the process continues.
- The host GET DATA object starts at the start of the response buffer under secure messaging. Host
  CMS validation reports unchecked noRevAvail signers in `revocation_checked`, the host EC point
  size is reported in generation and signing builds, and RSA work estimates name their failure.
- The Python module imports on Python 3.9. Python and .NET callback exceptions reach the caller
  unchanged, so a handler for the callback's own exception type catches them.
- C++ digest and tag size constants link, `eac::Extensions` is unusable after a failed `init`, and
  CMS verification links in builds with one hash selected. Builds that select only CBEFF format
  identification, only the validation workspace or only OCSP requests built from a certificate
  compile.
- A Rust manifest that selects an SCP03 or SCP11 role core, wire mode or AES width without the
  selectors it depends on fails with a message that names them.
- AVR keeps the card catalogs, validation presets, CRC, DigestInfo, curve constant, OID and RSA
  sieve tables in program memory, and assigns the EC curve records in code. This frees about 1 KB
  of SRAM in a full atmega2560 build. A build with SCP01 or SCP02 alone compiles the shared session
  code into that protocol.
- Path, CRL, OCSP and CMS validation repeat less parsing, hashing and compatibility work, so they
  charge less of each budget. FAST AES uses wider rounds in larger profiles, and GCM processes
  separate buffers without a preliminary copy.

## 4.0.0

This release changes the C API and the host ABI, which is now version 4. Rebuild every client. See
[Migrating to 4.0](docs/migration-4.0.md).

### Changed

- An RSA modulus that fills an enabled byte length with its top bit clear, such as RSA-2047 or
  RSA-3070, returns `TC_RSA_UNSUPPORTED`, and a signature by such a key gives `UNSUPPORTED` where it
  gave `INVALID`. RFC 8017 section 3.1 allows the length. A signature under a key with an
  unimplemented algorithm identifier, such as id-ea-rsa (2.5.8.1.1), is also `UNSUPPORTED`. RFC 3279
  section 2.3.1. ([#110](https://github.com/mistial-dev/tiny-crypto-c/issues/110))
- Trust anchor certificates must be current and must be CA certificates. Expired roots, `cA` FALSE
  roots and version 3 roots without a critical `basicConstraints` make a path invalid unless an
  exception flag allows them. RFC 5280 sections 4.2.1.9 and 6.2.
  ([#100](https://github.com/mistial-dev/tiny-crypto-c/issues/100),
  [#101](https://github.com/mistial-dev/tiny-crypto-c/issues/101))
- Path, CRL, OCSP and CMS validation reject RSA keys below 2048 bits, curves below 224 bits and SHA-1
  signatures unless an exception flag allows them. This covers target keys on curves the library
  cannot name, DSA target keys, and a SHA-1 content digest under an RSASSA-PSS CMS signature. NIST SP
  800-131A Rev. 2 Tables 2 and 8.
  ([#118](https://github.com/mistial-dev/tiny-crypto-c/issues/118))
- Path validation applies the RFC 5280 section 4 certificate profile: serial numbers, key
  identifiers, issuer `keyUsage` and the criticality of constraint extensions. A critical extension
  that must be non-critical, such as `authorityKeyIdentifier`, is now invalid. The card validators
  accept the non-critical policy constraints that Federal PKI allows.
  ([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99),
  [#109](https://github.com/mistial-dev/tiny-crypto-c/issues/109))
- Path validation rejects a `keyUsage` that the certificate's own key cannot perform, such as
  `keyEncipherment` on an EC key. An Ed25519 or Ed448 CA certificate must set `keyCertSign`. RFC 8813
  section 3, RFC 9295 section 3 and RFC 4055 section 1.2.
  ([#117](https://github.com/mistial-dev/tiny-crypto-c/issues/117))
- A CMS signer certificate with keyUsage must allow digitalSignature or nonRepudiation. The
  `signer_key_usage` verification policy field and each binding's option remove the rule. RFC 8550
  section 4.4.2. ([#114](https://github.com/mistial-dev/tiny-crypto-c/issues/114))
- CMS verification compares `signingCertificate`, `signingCertificateV2` and
  `cmsAlgorithmProtection`. A mismatch is invalid. Signature-only verification takes the signer
  certificate, and the `signing_certificate` policy field or each binding's option skips the
  certificate comparison. The host ABI credential, card and key-proof checks take the same option.
  RFC 5035 and RFC 6211.
  ([#115](https://github.com/mistial-dev/tiny-crypto-c/issues/115))
- Path validation rejects a `subjectAltName` dNSName outside the preferred name syntax, such as one
  with an underscore, a trailing period or a partial wildcard, unless
  `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` is set. RFC 5280 section 4.2.1.6.
  ([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99))
- A dNSName name constraint with a leading period is invalid. Path validation reads it as
  "subdomains only" under `TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS`. RFC 5280 section 4.2.1.10.
  ([#102](https://github.com/mistial-dev/tiny-crypto-c/issues/102))
- Credential, certificate and OCSP validation use less stack than 3.0.1 on
  Cortex-M4. The CHUID check in `docs/flipper-resources.md` now needs 9,876 bytes
  in place of 10,692. Entry frames of four validators grew by 16 to 40 bytes for
  the new option and report fields.
- CIV content signers and their paths must carry CertiPath `id-civContentSigning`
  (1.3.6.1.4.1.24019.1.1.2.4) when the initial policy set is empty. Caller initial policies replace
  that default. CertiPath OID Arc v4.0.

### Deprecated

- DSA. `TC_KEY_DSA` still identifies a DSA key in every language. No build verifies DSA signatures,
  and a DSA-signed certificate, CRL or OCSP response returns `UNSUPPORTED` as before (FIPS 186-5
  section 4).

### Added

- Plain certificate validation in the host ABI takes the TLS Baseline Requirements profile, as
  `Trust.baseline_requirements` in Python and Rust FFI and `ValidationTrust.BaselineRequirements`
  in .NET.
- `TC_FFI_trust` carries the initial policy set of the target path, exposed as
  `Trust.initial_policies` in Python, `ValidationTrust.InitialPolicies` in .NET and
  `Trust::initial_policies` in Rust FFI. Host callers can now validate CIV cards of an issuer other
  than CertiPath. RFC 5280 section 6.1.1 (c).
  ([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99))
- The imported BoringSSL corpus now covers its name constraint and name matching tests, and the
  OpenSSL corpus checks hostname and IP address constraints on their own. Both add OCSP responses,
  and OpenSSL adds CMS signed attribute failures.
  ([#112](https://github.com/mistial-dev/tiny-crypto-c/issues/112))
- `TINY_CRYPTO_RSA_ENABLE_VERIFY_8192`, off in every profile, adds 8192-bit moduli to RSA signature
  verification. Signing, decryption and key generation keep their sizes. Safe Rust gains
  `rsa::rsa8192`. ([#110](https://github.com/mistial-dev/tiny-crypto-c/issues/110))
- Program sizes for the RP2350 and the Flipper Zero's STM32WB55, the script that measures them and a
  Raspberry Pi Pico 2 example. See [embedded sizes](docs/embedded-sizes.md).
- A guide to the checks a caller makes [after path validation](docs/x509-path.md#after-path-validation):
  peer identity (RFC 9525 section 6), revocation, the leaf EC point and proof of possession. The
  client example gains an exact host comparison, and `TC_X509_general_name_within` warns against use
  as a hostname check (#127).
- `TC_X509_PATH_BASELINE_REQUIREMENTS` adds the CA/Browser Forum TLS Baseline Requirements 2.3.2 to
  path validation. It is off by default. See [TLS server profile](docs/x509-path.md#tls-server-profile).
  It holds the root and every path certificate to a serial number below 2^159, one bit less than
  RFC 5280 allows. `TC_X509_store_anchor` and the trust anchor records of every binding carry the
  root's serial number for this check (section 7.1.2).
  ([#111](https://github.com/mistial-dev/tiny-crypto-c/issues/111))
- An authenticated OCSP "unknown" answer is reported as its own outcome by OCSP verification, path
  revocation and credential validation, and is never good. An optional nonce mode accepts a response
  without a nonce and rejects a wrong one (RFC 9919 section 5). See
  [Migrating to 4.0](docs/migration-4.0.md#ocsp-unknown-status-and-nonces).
  ([#124](https://github.com/mistial-dev/tiny-crypto-c/issues/124))
- noRevAvail (RFC 9608). A certificate with it skips the revocation step and is reported
  `TC_X509_REVOCATION_NOT_AVAILABLE`, or unchecked in credential results.
  `TC_VALIDATION_REVOCATION_REQUIRED_FOR_ALL` and `require_no_rev_avail_evidence` require evidence
  for it. A forbidden combination or a malformed value is INVALID.
  ([#116](https://github.com/mistial-dev/tiny-crypto-c/issues/116))
- `max_depth` in `TC_X509_path_options` and `TC_validation_certificate_policy` limits the
  intermediates in a path. Self-issued certificates are free, as in RFC 5280 section 6.1.4(l), and
  `max_certificates` remains the resource bound.
  ([#103](https://github.com/mistial-dev/tiny-crypto-c/issues/103))
- SRVName otherName constraints (RFC 4985 section 4). An otherName constraint now applies only to
  names with its type-id. The PIV and TWIC FASC-N type-ids count as one. Types without a published
  comparison rule stay unsupported.
  ([#106](https://github.com/mistial-dev/tiny-crypto-c/issues/106))
- Wildcard dNSName SANs are evaluated under name constraints. Every name a wildcard stands for must
  be permitted and none may be excluded. A `*` in a constraint is now invalid.
  ([#104](https://github.com/mistial-dev/tiny-crypto-c/issues/104))
- Ed25519 and Ed448 verification for certificates, CRLs, OCSP responses and CMS signers through the
  native X.509 provider (RFC 8032, RFC 8410, RFC 8419). Build with `TC_ENABLE_ED25519` or
  `TC_ENABLE_ED448`, both off by default.
  An Ed448 CMS signer needs SHAKE256, which the CMS hash selections name as `shake256`.
  ([#126](https://github.com/mistial-dev/tiny-crypto-c/issues/126))
- ML-DSA-44, ML-DSA-65 and ML-DSA-87 verification for certificates, CRLs, OCSP responses and CMS
  signers through the native X.509 provider (FIPS 204, RFC 9881, RFC 9882), with C++, host FFI,
  Python, .NET and Rust support. Build with `TC_ENABLE_ML_DSA`, which the `full` target sets.
  CNSA 2.0 approves only ML-DSA-87.
  ([#107](https://github.com/mistial-dev/tiny-crypto-c/issues/107))
- `TC_X509_PATH_ALLOW_*` flags name each exception to the default certificate checks. The path, CMS,
  CRL signer, OCSP and host FFI interfaces carry them.
- C++, safe Rust, Rust FFI, Python and .NET expose the path exceptions as typed flags.
- The bindings take an optional path depth: `PathOptions::max_depth` in safe Rust, `max_depth` on
  `Trust` and the path policy in Rust FFI and Python, and `MaxDepth` in .NET. `TC_FFI_trust` ends
  with `max_depth` and `has_max_depth`.
  ([#99](https://github.com/mistial-dev/tiny-crypto-c/issues/99))
- Published Blowfish vectors, NXP AN12304 LRP vectors and split CBC receive tests, with documented
  limits and measured flash and context sizes for Flipper builds.
  ([#84](https://github.com/mistial-dev/tiny-crypto-c/issues/84),
  [#86](https://github.com/mistial-dev/tiny-crypto-c/issues/86))

### Fixed

- `TC_FFI_x509_path_check_revocation` returns `TC_FFI_ARGUMENT` for `has_max_depth`, which it
  ignored before. The host docs now describe `TC_FFI_REVOCATION_UNKNOWN` for this operation and
  revocation value 2.
- A zero-length dNSName name constraint now holds every DNS name, so a CA that excludes it can
  issue IP and email certificates. Such a CA used to make every certificate below it invalid. A
  zero-length rfc822Name constraint is invalid only against an email name. CA/Browser Forum TLS BR
  section 7.1.2.5.2 and RFC 5280 section 4.2.1.10.
  ([#111](https://github.com/mistial-dev/tiny-crypto-c/issues/111))
- OCSP returns UNSUPPORTED, previously INVALID, when no delegate verifies and one needed an
  unsupported algorithm. A delegate may have nonRepudiation instead of digitalSignature.
  RFC 6960 section 4.2.2.2, RFC 5280 section 4.2.1.3.
  ([#123](https://github.com/mistial-dev/tiny-crypto-c/issues/123))
- An OCSP response may hold several entries for the certificate, such as SHA-1 and SHA-256
  CertIDs. Revoked wins, other disagreements give no decision, and an unsupported CertID hash is
  skipped when another entry matches. RFC 9919 section 3.2.1.
  ([#122](https://github.com/mistial-dev/tiny-crypto-c/issues/122))
- A certificate with a critical `cRLDistributionPoints` passes validation that checks its
  revocation. Path validation alone accepts it with the new `revocation_follows` option. A delegated
  OCSP responder may carry one too, since its own revocation is checked next,
  unless it also has `ocsp-nocheck`. RFC 5280
  section 4.2.1.13. ([#125](https://github.com/mistial-dev/tiny-crypto-c/issues/125))
- Path building finds the path in any candidate order when other certificates share the issuer's
  name. It tries shorter paths first, verifies each signature before following a candidate and never
  repeats a name and key. RFC 4158 section 5.2. ([#120](https://github.com/mistial-dev/tiny-crypto-c/issues/120))
- Certificate parsing accepts any bytes in an extension outside the id-ce and id-pe arcs, so YubiKey
  attestation certificates can be read. An unrecognized critical extension is unsupported whatever
  it holds. RFC 5280 section 4.2.
  ([#119](https://github.com/mistial-dev/tiny-crypto-c/issues/119))
- A malformed mailbox name constraint, such as `a@b@example.com`, is invalid. A well-formed one
  stays unsupported, following RFC 9549 section 2.2.
  ([#105](https://github.com/mistial-dev/tiny-crypto-c/issues/105))
- Safe Rust trust anchors built from certificates keep the certificate version and validity period,
  so path validation checks them as C does. Before, an expired or `cA` FALSE root passed.
  `TrustAnchorList` records in Rust FFI, Python and .NET report the same three values, and the host
  row grew to 54 slots.
  ([#100](https://github.com/mistial-dev/tiny-crypto-c/issues/100),
  [#101](https://github.com/mistial-dev/tiny-crypto-c/issues/101))
- An authenticated CRL without cRLNumber now blocks a good result with `TC_TLV_UNSUPPORTED`, even
  from another key or scope, so a revocation listed only there cannot pass as GOOD. A current delta
  CRL without it does the same beside a base of its key and scope. That key and scope report no
  revocation, and the CRL has no effect when its signer is revoked. RFC 5280 sections 5.2 to 5.2.4.
  ([#113](https://github.com/mistial-dev/tiny-crypto-c/issues/113))
- The revocation check accepts an unrecognized extension whose value is not DER, as path validation
  does. RFC 5280 section 4.2.
  ([#119](https://github.com/mistial-dev/tiny-crypto-c/issues/119))
- An unusable CRL, such as one with a critical cRLNumber, no longer changes the result for
  certificates outside its issuer and distribution point scope. One that covers the certificate
  now returns its error even when another CRL reports the certificate as good. RFC 5280
  sections 5.2 and 6.3.3.
  ([#121](https://github.com/mistial-dev/tiny-crypto-c/issues/121))
- A CRL from one signing key no longer hides a revocation reported by another key that shares the
  issuer name. CRL numbers rank only the CRLs of one key. Every applicable CRL scope is read, a
  conflicting or unsupported CRL from one key blocks a good result, and the earliest of several
  revocations is reported. RFC 5280 sections 5.2.3 and 6.3.3.
  ([#113](https://github.com/mistial-dev/tiny-crypto-c/issues/113))

## 3.0.1

### Added

- Select the DES context size with `TINY_CRYPTO_DES_CONTEXT_MAX_KEYS`. The
  `d40` profile accepts 8-byte DES and 16-byte two-key TDEA keys and stores
  two schedules. Four contexts save 384 bytes with constant-time DES on AVR
  and Cortex-M4. The `single` profile accepts 8-byte keys. The default
  `full` profile retains the existing layout and key lengths. Build every
  user of `TC_DES_ctx` with the same configuration.
- Document DESFire D40 send and receive chaining with the existing CBC APIs.
  Tests replay a dfc-core EV3 handshake and verify two-key chaining.
- Add opt-in Blowfish ECB encryption and decryption and CBC decryption.
- Add opt-in NXP AN12304 LRP evaluation, LRICB for complete blocks, and CMAC.
  Callers supply padding, counter allocation, and protocol framing.

Both new ciphers are available through C, C++, safe Rust, and the host ABI
bindings. The host ABI major version remains 3.

### Fixed

- Include AN10922 diversification and both DESFire CRC widths in the Flipper
  `desfire` preset.
- Report invalid Blowfish CBC block lengths before checking for a loaded IV.
- Document the ignored low nibble in odd-length LRP inputs.

### Packaging

- Registry publication requires successful tag CI and a full verification
  run on the exact release commit.

## 3.0.0

Version 3.0.0 changes public C layouts and C++ block cipher interfaces. Rebuild consumers
with matching headers and configuration. See [Migrating to 3.0](docs/migration-3.0.md).

### Added

- The `tiny-crypto-rust` crate provides a safe `no_std` API. Cargo features and application
  manifests select the native operations to build. The `tiny-crypto-c-sys` crate exposes
  the C interfaces.

- C++11 wrappers cover CMS, X.509 path validation and revocation, PIV objects, TWIC
  cancellation lists and secure channels. See the [C++ guide](docs/cpp.md).

- Host ABI 3 provides a shared library for `tiny-crypto-python`, `OpenPhysical.TinyCryptoNet`
  and standalone Rust clients. It covers symmetric and public-key cryptography, certificate
  validation, secure channels and card operations.

- Added BLAKE2b, BLAKE2s, ChaCha20, Salsa20/20 and PBKDF2-HMAC. PBKDF2 callers supply
  a limit on the number of HMAC evaluations.

- Native elliptic curve operations now support P-521 and Brainpool P256r1, P384r1 and
  P512r1. `TC_EC_point_add` and `TC_EC_point_multiply` return both point coordinates.

- `TC_TLV_encoded_size` and `TC_TLV_encode` size and write definite-length TLV objects.
  APDU channels support proprietary commands and caller-driven exchanges with
  `TC_APDU_exchange_begin` and `TC_APDU_exchange_resume`.

- X.509 callers can write OCSP requests, inspect responses, prepare CRLs in memory
  and verify prepared CRL signatures. Card readers can supply OCSP evidence when
  validating a retained certificate.

- PIV-I and CIV have distinct card profiles. The new `piv_cbeff.h` header lets callers
  select biometric record readers independently of CMS verification. A separate CITE
  build selects test policy identifiers for federal test cards.

- Added optional Federal PKI, DoD external PKI and WidePoint certificate bundles.
  Host clients can decode RFC 5914 trust anchors and select anchors for path validation.

- TWIC NEXGEN supports RSA-2048 and P-384 Card Authentication. The offline SC QTL suite
  replays 32 captured cards with an optional PMO profile.

- Build options select cipher directions, one-shot and streaming interfaces, key sizes
  and key generation independently. The `mrtd` target groups the primitives for travel
  document readers. See [application targets](docs/targets.md).

- `TINY_CRYPTO_BUILD_SPLIT_SECTIONS=ON` lets the linker discard unused functions and
  data. `TINY_CRYPTO_X509_NAME_UNICODE=OFF` omits Unicode normalization tables. With
  that setting, preparing a non-ASCII directory string returns `TC_TLV_UNSUPPORTED`.

- Added support for GlobalPlatform SCP01, SCP02, SCP03 and SCP11, plus OSDP Secure Channel.

- Added 15 Flipper Zero build presets and PlatformIO package checks for embedded examples.

- `TINY_CRYPTO_ENABLE_CRC` builds `TC_CRC32_update` and `TC_CRC16_update`, the CRC-32 and
  ISO/IEC 14443-3 CRC-16 checksums over a caller-owned register. GZIP decoding shares the
  CRC-32 implementation.

- `TC_AES_CMAC_set_iv` and `TC_DES_CMAC_set_iv` load a caller-supplied chaining value into a
  streaming CMAC context for protocols that chain tags across frames.

- `TC_DES_CBC_encrypt_inverse` and `TC_DES_CBC_decrypt_inverse` run CBC with the block
  primitive swapped, as some card protocols require.

- `TINY_CRYPTO_ENABLE_AN10922` builds `TC_AN10922_diversify`, AN10922 key diversification over
  AES-128 CMAC and TDEA CMAC.

- Set `TINY_CRYPTO_RSA_WORD_MODE` or `TINY_CRYPTO_EC_WORD_MODE` to `wide` to use 64-bit
  limbs with a 128-bit intermediate product on compilers that provide `unsigned __int128`.

- `TINY_CRYPTO_MP_MONTGOMERY_MODE=integrated` combines multiplication and reduction
  in a single pass over the operands. The default uses separate passes.

- `TINY_CRYPTO_RSA_POWER_MODE=window` uses 4-bit windows for private RSA operations.
  Its masked table adds sixteen limb arrays to the caller's workspace. The binary ladder
  remains the default.

- `TINY_CRYPTO_EC_VERIFY_MODE=shamir` combines the two scalar multiplications in ECDSA
  verification and adds three field slots to `TC_EC_workspace`. The default performs
  the multiplications separately.

- `TINY_CRYPTO_AES_SBOX_MODE` gains `packed`, the algebraic S-box over four bytes in one 32-bit
  word, and `runtime-words`, the RAM table scanned one word at a time. Constant-time remains the
  default.

- `TINY_CRYPTO_KMAC_KECCAK_MODE=table` stores Keccak round constants and lane offsets in
  read-only tables. The default computes them in each round.

### Changed

- Zero-initialized CMS verification policies require DER envelopes. The numeric values
  for DER and BER are now 0 and 1 respectively. Migrate stored settings by name.
- `TC_validation_options_set_compatibility` selects CRL ordering, CMS envelope and signed
  attribute encodings, and handling of omitted RSA parameters. Each call replaces all
  four settings. See [validation options](docs/validation.md).
- PIV CRL target enumeration now excludes retired key management certificates by default.
  Zero-initialize `TC_PIV_crl_target_workspace` and set `include_retired` to 1 to include them.
- PIV card checks share storage between `scratch.gzip` and `scratch.point`. Size report
  storage using the configured `TC_PIV_CARD_CHECKS_MAX`.
- The `desfire` application target adds AES ECB, AES-CMAC, DES-CMAC, AN10922 and CRC.
- AES dynamic keys now track initialization and reject use before key setup. CMAC contexts
  retain one subkey. The GCM context and EC workspace layouts also changed.
- The AVR resource budgets in `tests/budgets/avr.json` are measured and enforced with avr-gcc 16,
  and `tools/measure_avr_resources.py --check` rejects another major version unless
  `--allow-compiler-mismatch` is passed. `--write-budgets` re-derives the ceilings from a
  measurement. The benchmark report finds the Pico SDK at `build-tools/pico-sdk` and the Arm
  compiler in the PlatformIO package without `PICO_SDK_PATH` or `PICO_TOOLCHAIN_PATH`.

### Removed

- Removed the pointer-only C++ AES and DES ECB overloads. Pass a fixed-size byte array
  or a `tiny_crypto::buffer` with the writable byte count.
- The AES CAVP block helpers are private. Use the public ECB functions for block tests.

### Fixed

- DES initialization and DRBG instantiation preserve caller inputs when an overlap
  check rejects the call. RSA CRT derivation preserves workspace contents when the
  initial work budget is insufficient.
- The DES CBC, CTR and OFB functions clear the context after a block cipher failure, as the
  AES functions do and the block cipher mode contract states.
- RSA private key validation reads the half-width fields and checks the factor widths in time
  that depends only on the key size.
- The DES round function and block cipher wipe their key-dependent intermediates before
  returning.
- Deterministic ECDSA signing runs the argument and work budget checks before deriving the
  nonce, so a rejected call leaves the workspace, signature and budget unchanged.
- DES weak-key and equal-component bundle checks run every comparison the key length selects
  and combine the results without branching.
- The Montgomery constant R² is computed with a doubling count that depends only on the
  modulus width, so a private RSA operation no longer branches on the top bit of a prime.
- The Miller-Rabin witness check masks bit zero at the limb width, so a 64-bit-limb build no
  longer resamples a witness whose low limb has only bits above 31 set.

## 2.1.0

### Added

- `TINY_CRYPTO_DES_SBOX_MODE` selects the constant-time algebraic DES S-box implementation or
  the faster combined lookup tables.
- `TC_X509_PATH_PURPOSE_TARGET_ONLY` applies the requested extended key usage purpose to the
  target certificate while continuing to parse and validate issuer extended key usages.

### Changed

- DES now defaults to constant-time S-boxes in every resource profile. Set
  `TINY_CRYPTO_DES_SBOX_MODE=fast` to use the combined lookup tables from 2.0.x.
- Fast DES builds use pre-expanded round keys to reduce round processing. Rebuild consumers
  with the same S-box configuration as the library because this setting affects DES context
  layout.

### Fixed

- Reject CRL source entries containing unparsed trailing fields.
- Apply the delegated OCSP signing purpose to the responder certificate without requiring
  that purpose on its issuing CA certificates.
- Check ECDSA curve sizes against temporary buffer capacity before processing external
  randomness.
- Generate null-argument probes for public API calls inside workflow test functions.

## 2.0.0

2.0 changes public interfaces across the library. See [migrating to 2.0](docs/migration-2.0.md).

### Added

- SP 800-90A Hash_DRBG, HMAC_DRBG and CTR_DRBG.
- AES-KW and AES-KWP.
- KMAC256, HKDF and SSKDF.
- ISO/IEC 9797-1 MAC algorithms 1 and 3.
- Raw RSA operations and RSA-4096.
- RFC 6979 deterministic ECDSA signing, with a separate external-random interface.
- The card and credential layer: ISO/IEC 7816-4 APDU handling, PIV commands, secure messaging,
  VCI, object readers, the catalog and inventory, key proofs, card inspection, OCSP, CRLs,
  trust-anchor controls, CMS validation and credential policy.
- C++ wrappers for the cryptographic operations, TLV, APDU, PIV commands, secure messaging,
  the inventory and card checks.
- `TINY_CRYPTO_TARGET` application targets: `full` builds every algorithm and format, `piv`
  builds SP 800-73-5 with the SP 800-78-5 algorithms, `twic` adds the TWIC Legacy and NEXGEN
  support, and `desfire` builds the MIFARE DESFire primitives used by dfc-core. See
  [application targets](docs/targets.md).
- `TINY_CRYPTO_ENABLE_TWIC` selects TWIC card support in the PIV modules. The TWIC rules live
  in the `twic_*` sources, so a PIV build compiles no TWIC code.
- `TINY_CRYPTO_TEST_NULL_GUARD` repeats every public C call in the tests with each pointer
  argument set to NULL under the sanitizers.

### Changed

- Byte inputs use `TC_bytes` and outputs `TC_buffer`. Operation statuses share `TC_result`.
- Workspaces, cleanup, overlap and failure behavior follow common conventions. Spans and
  written regions follow one storage rule, which also rejects ranges that wrap the address
  space.
- Short authentication tags use explicit `_short_tag` entry points. HMAC and KMAC tags meet
  the RFC 2104 and SP 800-185 length floors, with short tags down to 32 bits (SP 800-107
  Rev. 1).
- Stateful contexts clear keyed state after a failed initialization or finalization.
- Private RSA operations check the complete work budget before processing secret values.
- RSA-1024, P-192 and the TDEA-CMAC KBKDF PRF are build options that the predefined targets
  select.
- Authenticated revocation from OCSP or a CRL takes precedence over a good result.
- `TC_PIV_CMS_BIOMETRIC_LEGACY` is now `TC_PIV_CMS_BIOMETRIC_FIPS201_1`, and the
  `twic_authenticate` option `--legacy-biometric-signature` is now
  `--fips201-1-biometric-signature`.
- `TC_CHUID_PROFILE_LEGACY_KEY_MAP` is now `TC_CHUID_PROFILE_PIV_SP800_73_4`. The PIV CHUID
  profile applies the SP 800-73-5 fields and UUID versions.
- The APDU channel rejects answers longer than Ne (ISO/IEC 7816-4 section 5.1), and
  ISO/IEC 7816-4 TLV length fields above five bytes are INVALID.
- A failed SELECT or a reselection keeps the selected application and its security state
  (SP 800-73-5 Part 2 section 3.1.1).

### Removed

- `TC_ZEROIZE` and `TC_STRICT`. Argument checks and secret wiping are unconditional.
- The 1.x CMake option names. `retired_options` in `cmake/features.json` maps each to its
  replacement.
- The `piv-acu` and `piv-pd` targets. Use `piv` or `twic`.

## 1.0.1

- Adds embedded PIV/TWIC validation, PKI support, and target benchmarks.

## 1.0.0

- Initial release.
