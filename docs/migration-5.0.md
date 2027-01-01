<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Migrating to 5.0

Each entry gives the change and the edit it needs in caller code. Rebuild every C and C++ consumer,
because public structures and buffer bounds changed. The host ABI is now version 5, so install
matching Python, .NET and Rust clients with the shared library. The
[changelog](../CHANGELOG.md#500) lists every change.

## Footgun switches

Algorithms outside the ordinary set belong to one of three classes, named in their declarations and
in every binding's documentation.

| Class        | Meaning                                   | Effect                                 |
| ------------ | ----------------------------------------- | -------------------------------------- |
| Footgun      | Unsafe without protocol-specific controls | Compiled out unless its switch is set  |
| Deprecated   | Withdrawn or disallowed for new use       | Built only when you name it, no switch |
| Transitional | Approved today with a published end date  | Label only                             |

Set a switch only for a protocol that requires the operation. With CMake use
`-DTINY_CRYPTO_FOOTGUN_<NAME>=ON`. Direct source builds define `TC_FOOTGUN_<NAME>=1`. Selecting a
footgun feature without its switch stops the build with the switch's name.

| 4.0 use                                    | 5.0 switch                                 |
| ------------------------------------------ | ------------------------------------------ |
| `_short_tag` functions, tags below 8 bytes | `TC_FOOTGUN_SHORT_TAGS`                    |
| 8-byte DES keys, DES CMAC, DES KDF PRF     | `TC_FOOTGUN_SINGLE_DES`                    |
| `TC_DES_REJECT_WEAK_KEYS=0`                | `TC_FOOTGUN_DES_WEAK_KEYS`                 |
| `TC_RSA_raw_public`, `TC_RSA_raw_private`  | `TC_FOOTGUN_RSA_RAW`                       |
| `TC_AES_EAX_PRIME_*`                       | `TC_FOOTGUN_EAX_PRIME`                     |
| `TC_PIV_CITE_TEST_OIDS`                    | `TC_FOOTGUN_CITE_TEST_OIDS`                |
| `TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED`        | `TC_FOOTGUN_UNSIGNED_CHUID`                |
| `TC_CMS_SIGNING_CERTIFICATE_UNCHECKED`     | `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` |

- Weak, semi-weak and degenerate DES keys are now rejected. A TDEA bundle whose adjacent keys
  repeat, such as K1 = K2, counts as degenerate.
- The `desfire` target sets the single DES and weak key switches. The `mrtd`, `twic` and `piv`
  targets need no switch. `full` builds everything except footguns.
- GCM's default functions accept an 8-byte tag. Replace `TC_AES_GCM_*_short_tag` calls that used
  8 bytes with the ordinary functions.

| Binding   | Gate                                                                            |
| --------- | ------------------------------------------------------------------------------- |
| C and C++ | Footgun declarations and wrappers exist only with the switch                    |
| Host ABI  | `TC_FFI_UNSUPPORTED` without the switch. `TC_FFI_footguns()` lists the switches |
| Safe Rust | Cargo features `footgun-short-tags`, `footgun-rsa-raw` and so on                |
| Rust host | The same features, and `parse::footguns()` for the loaded library               |
| Python    | Calls move to `tiny_crypto.footguns`, which raises `NotImplementedError`        |
| .NET      | `[Experimental]` diagnostics `TCFG00x`                                          |

Python replaces `short_tag=True` with the `footguns` function of the same name,
`crypto.rsa_raw_public` with `footguns.rsa_raw_public` and `chuid(..., TWIC_UNSIGNED)` with
`footguns.unsigned_chuid`. `iso9797()` returns the full 8 bytes, and `footguns.iso9797` returns a
shorter tag. .NET replaces `shortTag: true` with the methods of `Footguns`. `AeadMode.EaxPrime`
selects the short policy itself. Suppress the `TCFG00x` diagnostic where you accept the risk.

The signing-certificate opt-out changes shape in every binding. Safe Rust and the Rust host crate
remove the `allow_unchecked_signing_certificate` field and argument. The feature
`footgun-unchecked-signing-certificate` adds
`VerificationPolicy::with_unchecked_signing_certificate` in safe Rust and methods with
`unchecked_signing_certificate` in their names in the host crate, listed on the
[host page](footguns-rust-host.md#unchecked-signing-certificate). `Inventory::check` and
`check_with_evidence` drop the argument. Safe Rust's `VerificationPolicy` is now
`#[non_exhaustive]`, so start from `VerificationPolicy::default()` and assign the fields you change:

```rust
/* 4.0 */
let policy = VerificationPolicy {
    allow_any_signer_key_usage: true,
    ..Default::default()
};

/* 5.0 */
let mut policy = VerificationPolicy::default();
policy.allow_any_signer_key_usage = true;
```

Python replaces the `allow_unchecked_signing_certificate` argument with the
`footguns.*_unchecked_signing_certificate` functions, and .NET replaces
`allowUncheckedSigningCertificate: true` with
`signingCertificate: SigningCertificateRule.Unchecked`.

[Footgun switches](footguns.md) explains each switch.

## C and C++

### PIV catalog entries are copies

`TC_PIV_catalog_at` and `TC_PIV_catalog_find` returned pointers to constant entries. The tables now
stay in program memory on AVR, so `TC_PIV_catalog_get` and `TC_PIV_catalog_lookup` copy an entry
into your storage and return a status.

```c
/* 4.0 */
const TC_PIV_object_info* entry = TC_PIV_catalog_find(application, profile, tag);
if (entry != NULL)
  use(entry);

/* 5.0 */
TC_PIV_object_info entry;
if (TC_PIV_catalog_lookup(application, profile, tag, &entry) == TC_OK)
  use(&entry);
```

`TC_RESULT_END` reports a missing entry and `TC_RESULT_UNSUPPORTED` a pair without a catalog.
`TC_PIV_object.info` is now a `TC_PIV_object_info`, so write `object.info.tag` where you wrote
`object.info->tag`. The C++ names are `piv_catalog_get` and `piv_catalog_lookup`.

### EAX' ciphertext and tags

EAX' now follows the ANSI C12.22 counter and tag rules. Data sealed by 4.0 fails to verify with
`TC_AES_EAX_PRIME_decrypt`, and 4.0 peers reject 5.0 messages. Upgrade both ends together, and
decrypt stored 4.0 data with a 4.0 build before you seal it again.

`TC_AES_EAX_PRIME_encrypt` and `TC_AES_EAX_PRIME_decrypt` now require a cleartext header longer
than 16 bytes and return `TC_ERROR` otherwise. Shorter headers admit forgeries without the key.
C12.22 messages with such headers need a longer header on both ends. Safe Rust returns
`Error::Argument` and the host clients report an argument error.

### SCP02 BEGIN R-MAC

The card answers `BEGIN R-MAC SESSION` with `9000` alone (GPCS 2.3.1 section E.5.3.6). Remove the
response protection calls for that exchange, then call `TC_SCP02_begin_rmac` on each end with the
clear command.

```c
/* 4.0: the BEGIN R-MAC response carried an R-MAC */
TC_SCP02_begin_rmac(&card, begin);
TC_SCP02_response_protect(&card, begin, data, 0x9000, output, &written);

/* 5.0: send 9000, then protect responses from the next command on */
TC_SCP02_begin_rmac(&card, begin);
```

### Secure channel statuses

SCP01 and SCP02 calls in the wrong role or phase return `TC_SCP_INVALID`, as SCP03 and SCP11 do.
Missing and overlapping arguments still return `TC_SCP_ARGUMENT`. OSDP returns `TC_OSDP_SC_ERROR`
when AES key setup fails, so add the case to exhaustive switches.

### Sizes and structures

- Define `TC_PIV_CARD_CHECKS_MAX` as 52 or more if you override it.
- Size card CVC and key response buffers from `TC_PIV_SM_CARD_CVC_MAX_BYTES` (276) and
  `TC_PIV_SM_KEY_RESPONSE_BYTES`.
- A 16-bit target that relied on the default `signature_work` sets it to the widest curve it
  accepts, such as 16,384 for P-256. The default is now 33,792.
- `TC_CMS_signed_data` gained `envelope`. `TC_CMS_signed_data_read` fills it. A value you build by
  hand selects DER when zeroed, so set `TC_CMS_ENVELOPE_BER` for BER input.
- `TC_PIV_CHUID_report` gained `twic_reader_policy`, and `TC_X509_revocation_scope` gained two
  `size_t` members. Size storage with `sizeof`.
- `TC_X509_revocation_workspace` and `TC_CMS_credential_workspace` gained `views`. Point it at an
  array of `TC_X509_REVOCATION_VIEWS` `TC_X509_certificate` values that no other scratch array
  shares. A NULL pointer is an argument error. `TC_validation_workspace_init` and
  `TC_VALIDATION_ARENA_BYTES` provide the storage.

### PIV card check inputs

`TC_PIV_card_check` returns `TC_PIV_ARGUMENT` for an object whose `value` differs from the value of
the one definite TLV in `encoded`, and for an `EMPTY` object with value bytes. Set both spans from
the same response, or pass the objects of a `TC_PIV_inventory` unchanged. A requirement that needs a
digest for one object names its container, and `TC_PIV_card_prove_keys` needs room for one entry per
requested key before it sends a command.

### Stricter validation

No option restores these results.

- MD2, MD4 and MD5 signatures are `INVALID` before a signature provider sees them.
- A trust anchor extension list with a `keyUsage` without `keyCertSign` is `INVALID`.
- Path options with unknown `key_usage` bits, a required EKU without a purpose or both SCP11 roles
  return `ERROR`.
- Composed PIV validators accept TWIC profiles only with `TC_ENABLE_TWIC`.
- An authenticated CRL can now override an OCSP good answer.

A DSA with SHA-1 signature is now `INVALID` where 4.0 reported `UNSUPPORTED`.
`TC_X509_PATH_ALLOW_SHA1` restores `UNSUPPORTED`.

### C++ wrappers

| 4.0                                    | 5.0                                             |
| -------------------------------------- | ----------------------------------------------- |
| `get_c_ctx()`, a reference             | `native()`, a pointer                           |
| `piv::authenticate_security`           | `validation::authenticate_security` (`cms.hpp`) |
| `piv::check_security_digest`           | `validation::check_security_digest` (`cms.hpp`) |
| `piv::sm_peer_matches(session, cert)`  | `session.peer_matches(cert)`                    |
| `piv::sm_ciphertext_size(length, out)` | `PIVSM::ciphertext_size(length, out)`           |
| `piv_catalog_at`, `piv_catalog_find`   | `piv_catalog_get`, `piv_catalog_lookup`         |
| `twic::uuid_match(..., bool& matched)` | `twic::uuid_match(..., int& matched)`           |

```cpp
// 4.0
const TC_AES_ctx& context = aes.get_c_ctx();
bool matched = false;

// 5.0
const TC_AES_ctx* context = aes.native();
int matched = 0;
```

`piv_objects.hpp` no longer includes `credential.h`. `twic::privacy_key` is now a class that wipes
its key and cannot be copied, so pass `key.native()` to C functions. Check the results of Blowfish
and LRP methods and of `DRBG::random_source`, which are `[[nodiscard]]`. Give `TLVReader::init` an
array that outlives the reader.

## Host ABI

Check that `TC_FFI_abi_version` returns 5 and link `libtiny-crypto-c-ffi.so.5` or `.5.dylib`.
Generate or copy the declarations from the same source revision.

### Byte spans are records

Every exported function takes `TC_FFI_bytes` for input and `TC_FFI_buffer` for output.

```c
/* ABI 4 */
TC_FFI_digest(TC_FFI_SHA256, message, length, digest, sizeof digest);

/* ABI 5 */
TC_FFI_digest(TC_FFI_SHA256, (TC_FFI_bytes){message, length},
              (TC_FFI_buffer){digest, sizeof digest});
```

A null pointer is valid with a zero count where the operation accepts empty data. Callbacks still
receive a pointer and a length.

### Work budgets are pointers

Validation, card check, inventory, path, CRL target and OCSP request encoding calls take
`size_t* work`. The proof calls also take `uint32_t* proof_work`. The counter returns the remaining
budget, so reset it before an unrelated call.

```c
/* ABI 4 */
status = TC_FFI_x509_ocsp_request_encode(job, hash, certificate, issuer, nonce, limits,
                                         budget, encoded, &length);

/* ABI 5 */
size_t work = budget;
status = TC_FFI_x509_ocsp_request_encode(job, hash, certificate, issuer, nonce, limits,
                                         &work, encoded, &length);
```

### Flags and statuses

- Pass path exceptions in `trust->path_flags`. `TC_FFI_x509_path_check` rejects them in `flags`.
- Handle `TC_FFI_STATE`, `TC_FFI_ENTROPY` and `TC_FFI_LIMIT` for wrong-state objects, failed entropy
  callbacks and short outputs.
- Under secure messaging, the GET DATA object starts at the start of the response buffer. Remove any
  offset you added for the `87` header.
- Call `TC_FFI_scp02_begin_rmac` on both ends after the `9000` answer to BEGIN R-MAC.
- Treat `TC_FFI_STATE` as "no usable object here". Calls on zeroed, cleared, finished or aborted
  storage return it, as do secure channel calls in the wrong role or phase. Code that matched
  `TC_FFI_ARGUMENT` or `TC_FFI_INVALID` for those cases needs the new value. Python raises
  its status error with `Status.STATE` and .NET raises `InvalidOperationException`.
- Keep a TDEA secure channel session at the address where you initialized it. A copy returns
  `TC_FFI_STATE`.
- Clear or zero store, index and import storage before you call `init` on it again.
- Use AES-EAX tags of 4 bytes or more. Shorter tags are an argument error.

## Rust host client

Depend on the `tiny-crypto-host` crate and set `TINY_CRYPTO_LIB_DIR`, or keep copying modules as
each module header lists. Budgets are borrowed mutably, and each call charges them.

```rust
// 4.0
let report = trust.validate_certificate(encoded)?;
let capture = link.inventory(Plan::default())?;
let object = lds::read(der, limits)?;

// 5.0
let report = trust.validate_certificate(encoded)?; // `trust` is `mut`
let capture = link.inventory(&mut Plan::default())?;
let object = lds::read(der, &mut limits)?;
```

The APDU channel transport writes into the slice it receives.

```rust
// 4.0
let response = channel.transceive(command, |apdu, capacity| card.transmit(apdu, capacity))?;

// 5.0
let response = channel.transceive(command, |apdu, reply: &mut [u8]| {
    card.transmit_into(apdu, reply)
})?;
```

Here `card.transmit_into` is your function returning `Option<usize>`. `peer_matches`,
`sm_peer_matches` and `verify_receipt` return `Result<(), Error>`, so replace a test of the `bool`
with `?`. `twic_ccl` store `acquire` returns `Ok(None)` before the first publication, and `publish`
takes `&mut self`. SCP11 `Authorize` callbacks must be `Send`.

These security answers are a `parse::Verdict` in place of `bool`: name matching and constraints,
`x509_checks::valid_at`, `check_content_digest`, `matches_fascn`, `Identifiers::matches`,
`check_expiration`, LDS group checks, `rsa_exponent_in_fips_range` and `FreshnessPolicy::is_fresh`.
Call `passed()` or match on the value. `twic_ccl` lookups return `Listing`, where `Listed` means the
card is canceled.

`cms::SignedData` gained `encoding`, so add the field where you build or destructure one.
`check_digest_algorithm` applies that framing and rejects a BER `digestAlgorithms` in data read as
DER. Read such input with the BER encoding. For a SET you hold on its own, call
`cms::check_digest_algorithm_set`.

## Safe Rust

### One work budget

Bounded operations take `&mut WorkBudget`, in place of `&mut usize` and the separate public-key,
gzip and LDS budgets. `SignatureBudget` is another name for it.

```rust
// 4.0
let mut work = 100_000;
let digest = cms::content_digest(encoded, algorithm, limits, &mut frames, &mut work, &mut output)?;

// 5.0
let mut work = WorkBudget::new(100_000);
let digest = cms::content_digest(encoded, algorithm, limits, &mut frames, &mut work, &mut output)?;
```

Work queries such as `verify_work` and `raw_work` return `usize`, so change `u32` variables that
hold them. `WorkBudget` is no longer `Copy`. Pass it by `&mut`, or call `clone` for a separate
allowance. Public-key operations need a target with a `usize` of at least 32 bits.

### Keys are borrowed

```rust
// 4.0
let key = Aes128::new(bytes);

// 5.0
let key = Aes128::new(&bytes);
```

The same applies to the other fixed-size key and secret constructors. Clear your own copy.

### AEAD opening states the tag length

```rust
// 4.0
key.open_in_place(nonce, aad, &mut payload, &tag)?;

// 5.0
key.open_in_place(nonce, aad, &mut payload, &tag, TagLength::FULL)?;
```

Use `open_short_tag_in_place` or `open_short_tag_into` when your protocol fixes a short tag.

### Security answers are a `Verdict`

`valid_at`, `is_within`, `constant_time_eq`, `rsa::exponent_in_fips_range`, the name comparison and
constraint checks, `check_content_digest`, `matches_fascn`, `matches_chuid`, `check_expiration`,
`card_report::Report::accepts` and both `peer_matches` return `Verdict`. `lds::check_group_hash` and
`SecurityObject::check_group` return `Option<Verdict>`. The `twic_ccl` `contains` lookups return
`Listing`, where `Listed` means the card is canceled.

```rust
// 4.0
if certificate.valid_at(now)? {
    accept();
}

// 5.0
if certificate.valid_at(now)?.passed() {
    accept();
}
```

```rust
// 4.0
if list.contains(&fascn, 16)? {
    reject();
}

// 5.0
if list.contains(&fascn, 16)?.is_listed() {
    reject();
}
```

Handle path, CRL and OCSP results, which are now `must_use`.

### SCP01 and SCP02

```rust
// 4.0
let command = scp_tdea::Command { header: [0x80, 0xca, 0, 0], data };
let (pending, external) = host.external_authenticate(0x84, 0x03)?;
let host = pending.finish(0x9000)?;

// 5.0
let command = apdu::Command::new(0x80, 0xca, [0, 0]).with_data(data);
let (pending, external) = host
    .external_authenticate(0x84, SecurityLevel::CommandEncryption)
    .map_err(TransitionError::into_error)?;
let host = pending.finish(apdu::Response::parse(&[0x90, 0x00])?)?;
```

`Host::protect` takes `&Command` and returns the protected `Command`, which you encode with
`encode_proprietary`. `activate_over` and `exchange` can run the transport for you.

### SCP03 and SCP11 transitions

`?` no longer converts `TransitionError` into `Error`. A refused request returns the session stage,
so match on the variants to keep it, or drop the session with `into_error`.

```rust
// 4.0
let (session, response) = session.exchange(channel, command, scratch, output)?;

// 5.0
let (session, response) = session
    .exchange(channel, command, scratch, output)
    .map_err(TransitionError::into_error)?;
```

Activation follows the same rule. `activate_over` and `external_authenticate` for SCP01, SCP02 and
SCP03, and the SCP11 `activate`, `activate_host` and `activate_card` methods, return the handshake
stage in `TransitionError::Rejected` when the request is refused before anything is sent. You can
correct the request and call again with the same keys.

SCP11 `authorizations` and `authorization_rules` now yield an `Option`. `None` means the certificate
has no BF20.

### Names, fields and bounds

| 4.0                                       | 5.0                                          |
| ----------------------------------------- | -------------------------------------------- |
| `verify_short`, `authenticate_short_into` | `verify_short_tag`, `authenticate_short_tag` |
| `entry.tag` on a catalog `Entry`          | `entry.tag()`                                |
| `card_report::Report::from_native`        | the report returned by the card check        |
| `validation::Workspace::credential`       | removed from the public API                  |
| `Fingerprint { .. }` struct literal       | `Fingerprint::new(privacy_key, plaintext)`   |

Entropy sources for `Drbg` and `CardPolicy` callbacks must be `Send`. TWIC live authentication
buffer structs gained fields, so build them with their `new` constructors. `apdu::Channel`
transport failures are `Error::Io`, and several AEAD and primitive mistakes are `Error::Limit` or
`Error::Argument` where they were `Error::NativeFailure`. Update matches on the error.

## Python

Install the `tiny_crypto` package. If you copy files into your project, copy the `tiny_crypto`
directory and `tiny_crypto_constants.py`. Earlier module names such as `tiny_crypto_scp03` still
import.

```python
# 4.0
crypto.piv_link(card, exchanges=8).select(1)
protocol.begin_host(config=configuration, challenges=challenges, card_cryptogram=cryptogram)

# 5.0
crypto.piv_link(card, exchanges=8).select(PivApplication.PIV)
protocol.begin_host(configuration=configuration, challenges=challenges, card_cryptogram=cryptogram)
```

- Pass enum members. A plain integer raises `TypeError`.
- Catch `ValueError` for rejected key, nonce, tag and input lengths, malformed APDU responses and
  a malformed key passed to `rsa_cost`.
- Catch `StaleRevisionError` when publishing a TWIC list against an old revision.
- Pass `profile=TlvProfile.BER` to `cms_digest_algorithms_check` for a BER `SignedData`.

## .NET

The APDU transport writes its response into the span it receives.

```csharp
// 4.0
ApduTransmit transmit = (command, capacity) => card.Transmit(command, capacity);

// 5.0
ApduTransmit transmit = (command, response) =>
{
    byte[] reply = card.Transmit(command, response.Length);
    reply.CopyTo(response);
    return reply.Length;
};
```

Statuses, security levels, catalog flags and trust anchor fields are enums.

```csharp
// 4.0
session.BeginRmac(0x10);
if (error.Status == 4) Reject();

// 5.0
session.BeginRmac(ScpSecurityLevel.ResponseMac);
if (error.Status == NativeStatus.Invalid) Reject();
```

Catch `ArgumentException` for short destinations and bad request values,
`CryptographicException` for keys and inputs that an RSA operation rejects, `OverflowException` for
exhausted limits and `InvalidOperationException` for overlapping calls on one object.
