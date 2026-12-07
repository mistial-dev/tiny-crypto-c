<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Rust API and selector reference

[Quick start](rust.md) ·
[Complete selector list](../bindings/rust/sys/capabilities.toml)

`Error` implements `core::error::Error` on hosts and on bare metal.
Build the full API reference from a checkout.

```sh
cargo doc -p tiny-crypto-rust --all-features --no-deps --open
```

## Application builds

Use Cargo features for operations a dependency always needs. If you depend on
the Git repository, pin a revision or release tag in your `Cargo.toml`.
[Git dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#specifying-dependencies-from-git-repositories)

The final application can add selections through `TINY_CRYPTO_CONFIG`. Use the
manifest for selectors marked `cargo = false` and to set an `allow` list for the
whole build. Cargo's dependency features and the manifest's `select` list are
combined. The build fails when the resulting public capabilities exceed `allow`.
Both manifest lists expand shortcuts.

For example, keep the `sha256` feature from the quick start and add P-256
verification. Save the following as `crypto.toml` in your application.

```toml
schema = 1
select = ["p256-ecdsa-verify-prehashed"]
allow = ["sha256", "p256-ecdsa-verify-prehashed"]

[limits]
flash_bytes = 32768
static_ram_bytes = 2048
```

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo check
```

Run `cargo tree -e features` to see what each dependency requests. `BUILD_REPORT`
lists the resolved operations, target, and build fingerprint. To check the
example's limits, build and link your firmware, then pass its ELF and the sys
crate's `out/build-report.json` from the same build to the image checker. The
checker includes the runtime in the totals. It uses `arm-none-eabi-size` by
default. Use `--size-tool` to select another tool.
[Image checker](../tools/check_rust_image.py)

```sh
python3 tools/check_rust_image.py path/to/build-report.json path/to/firmware.elf
```

Use `full` for host testing. [Test commands](rust-testing.md#run-the-host-checks)

### Tune native implementations

Add `[tuning]` to choose implementations for the operations in the manifest
or dependency features. An entry requires the corresponding native family.
For example, a build that already enables AES-GCM and elliptic curves can use:

```toml
[tuning]
aes_sbox = "packed"
gcm_ghash = "bitwise"
ec_limbs = "byte"
```

| Setting     | Values                                                        |
| ----------- | ------------------------------------------------------------- |
| `aes_sbox`  | `constant-time`, `packed`, `fast`, `runtime`, `runtime-words` |
| `gcm_ghash` | `auto`, `bitwise`, `wide`, `fast-table`, `hardware`           |
| `ec_limbs`  | `auto`, `byte`, `wide`                                        |

An omitted entry uses the native default. AES `fast` and GHASH `fast-table`
use key-dependent lookups. The GHASH table adds 256 bytes to the GCM context,
including the temporary context used by one-shot calls. EC `wide` needs a
C compiler with `unsigned __int128`. Check
`native_tuning` in the build report for the effective S-box, GHASH backend,
and EC limb width.

With either runtime S-box mode, call `unsafe { tiny_crypto_rust::initialize_aes_sbox() }`
once during exclusive startup. The forward S-box uses 256 bytes of RAM. Builds that use
inverse AES keep another 256-byte table. Keep other callers, cores, and interrupt handlers
out of AES until initialization returns. Publish the tables through the platform's startup
synchronization before releasing those callers.

For `gcm_ghash = "hardware"`, supply a safe multiplication function with the signature
`fn(&[u8; 16], &[u8; 16]) -> [u8; 16]`. Define the hook once with
`tiny_crypto_rust::define_ghash_provider!(ghash_multiply)` in the application or its
platform crate. The function receives the accumulator and hash subkey in SP 800-38D
bit order. Bring up the accelerator before using AES-GCM and serialize access if
callers can overlap. Keep timing and memory access independent of the inputs and
discard any copies before returning. Return the complete product synchronously
and keep the provider panic-free. See the [host reference probe](../tests/rust/aes_tuning_probe.rs)
for the provider wiring and the same vector through one-shot and streaming GCM.

## Cryptography reference

| Module                         | Example selectors                                                                                                                 |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `hash`                         | `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `md5`                                                                             |
| `checksum`                     | `crc16`, `crc32`                                                                                                                  |
| `aead::gcm`                    | `aes128-gcm-seal`, `aes256-gcm-open`                                                                                              |
| `aead::ccm`                    | `aes128-ccm-seal`, `aes256-ccm-open`                                                                                              |
| `aead::eax`, `aead::eax_prime` | `aes128-eax-seal`, `aes128-eax-prime-open`                                                                                        |
| `aead::siv`                    | `aes128-siv-seal`, `aes256-siv-open`                                                                                              |
| `block`                        | `aes128-block-encrypt`, `aes128-block-decrypt`                                                                                    |
| `modes`                        | `aes128-cbc-encrypt`, `aes192-ctr`, `aes256-ofb`                                                                                  |
| `des`                          | `des-block-encrypt`, `tdea2-cbc-encrypt-inverse`                                                                                  |
| `mac::hmac`                    | `hmac-sha256-generate`, `hmac-sha384-verify`                                                                                      |
| `mac::kmac256`                 | `kmac256-generate`, `kmac256-verify`                                                                                              |
| `mac::cmac`                    | `aes128-cmac-generate`, `aes256-cmac-verify`                                                                                      |
| `mac::des_cmac`                | `des-cmac-generate`, `tdea2-cmac-verify`                                                                                          |
| `mac::iso9797`                 | `iso9797-alg3-tdea2-method2-generate`                                                                                             |
| `keywrap`                      | `aes128-kw-wrap`, `aes256-kwp-unwrap`                                                                                             |
| `kdf::hkdf`                    | `hkdf-sha256-extract`, `hkdf-sha256-expand`, `hkdf-sha256-derive`                                                                 |
| `kdf::sskdf`                   | `sskdf-sha1`, `sskdf-sha224`, `sskdf-sha256`, `sskdf-sha384`, `sskdf-sha512`                                                      |
| `kdf::kbkdf`                   | `kbkdf-hmac-sha256-counter`, `kbkdf-cmac-aes128-pipeline`, `kbkdf-fixed-input`                                                    |
| `kdf::an10922`                 | `an10922-aes128`, `an10922-tdea2`, `an10922-tdea3`                                                                                |
| `drbg`                         | `drbg-hash-sha256`, `drbg-hmac-sha384`, `drbg-ctr-aes128-no-df`                                                                   |
| `ec`                           | `p256-ecdsa-verify-prehashed`, `p384-keygen`                                                                                      |
| `rsa`                          | `rsa2048-keygen`, `rsa2048-raw-public`, `rsa2048-raw-private`, `rsa2048-pkcs1v15-encode-sha256`, `rsa2048-pkcs1v15-verify-sha256` |

### Hashes and checksums

Hash a whole message with `digest` or update the hash as bytes arrive. The
`sha256` Cargo feature enables both. Select `sha256-oneshot` or
`sha256-stream` in an application manifest to build one form. The same
suffixes apply to `sha1`, `sha224`, `sha384`, `sha512`, and `md5`.
Use `checksum` for incremental CRCs and MD5 for existing formats.

### Authenticated encryption

Use each mode's `TagLength::FULL` for a 16-byte tag, or
`TagLength::try_from(bytes)` to validate a protocol's configured length.
GCM, CCM, and EAX tag equality scans tag contents in constant time for
public lengths. For raw bytes, use `constant_time_eq` when comparing an
authentication value directly. Use the operation's verifier or open method
when checking an incoming tag against a message.

**GCM.** Choose each operation by AES key width. In a selector manifest,
`aes128-gcm-seal-oneshot` gives `seal_in_place` and `seal_into`, and
`aes128-gcm-seal-stream` gives `sealer`. The `aes128-gcm-seal` shortcut
enables both. Supply all associated data before the first streaming chunk.
Select `aes128-gcm-open` separately. It verifies the tag before releasing
plaintext and clears the output on a tag mismatch. Use a fresh nonce for
each message under a key. Prefer 12-byte nonces and 16-byte tags.

**CCM.** Give each packet a 7- to 13-byte nonce, all associated data, and a
detached tag when opening. `Nonce::maximum_payload_bytes` gives the payload
limit for that nonce length. A tag mismatch clears the output.

**EAX and EAX-prime.** Seal or open a whole message in place or into another
slice. For EAX, pass the nonce and associated data separately.
`TagLength::FULL` gives a 16-byte tag. EAX-prime uses the cleartext header as
its nonce and returns a four-byte tag in wire order. The ANSI C12.22 worked
vectors use AES-128.

**SIV.** Put the CMAC key first and the CTR key second. The selector names
each key's width. For instance, `aes128-siv-seal` takes 32 key bytes and returns
a detached 16-byte tag. Pass up to 126 ordered `AssociatedData` components.
Count empty components and put the nonce last when using one. The same key,
plaintext, and associated data produce the same output.

### Blocks and cipher modes

For CBC, CTR, and OFB, append `cbc-encrypt`, `cbc-decrypt`, `ctr`, or `ofb`
to the AES width. Construct a key with `modes::Aes128::new` (or the selected
width), then borrow it for each message. CBC accepts complete blocks. The caller
supplies any padding. CTR and OFB accept arbitrary chunk sizes and keep leftover
keystream for the next call. CTR rejects counter exhaustion before changing the
stream or payload. These modes require separate message authentication.

Each key schedule occupies 176, 208, or 240 bytes for AES-128, AES-192, or
AES-256, respectively. A message borrows its expanded key and stores only
the state for its mode.

The `block` module offers typed key schedules and in-place single-block operations.
Select the `aes128-block-encrypt` or `aes128-block-decrypt` Cargo feature for
AES-128, or use the analogous AES-192 or AES-256 feature. The `aes128`,
`aes192`, and `aes256` shortcuts in `crypto.toml` each select both directions.
Each schedule is sized for its own width, even in builds that use several
widths.

For DES and TDEA, combine `des`, `tdea2`, or `tdea3` with
`block-encrypt`, `block-decrypt`, `cbc-encrypt`, or `cbc-decrypt`.
The `-inverse` CBC forms are selected in the application's `crypto.toml` for
protocols that swap the block cipher directions. The `Des`, `Tdea2Key`, and
`Tdea3Key` types expand one schedule per key. Each CBC session borrows that
schedule and owns its IV and chaining state. Pass complete eight-byte blocks
in one call or in chunks.
The protocol handles padding and authentication.

For CTR and OFB, append `ctr` or `ofb` to the key prefix. Each session
applies the same operation in both directions and keeps unused keystream
bytes between calls. CTR uses a big-endian counter across the eight-byte
block. Use disjoint counter ranges for CTR and a unique IV for OFB under
each key. A CTR request that would wrap the counter returns `Error::Limit`
before writing output.

Select DES and TDEA CFB in the application's `crypto.toml`. Use the key
prefix with `cfb1-encrypt`, `cfb8-decrypt`, or the corresponding direction
for one-, eight-, or 64-bit segments. CFB1 takes a bit count and
processes each input byte most significant bit first. CFB8 accepts any byte
count. For CFB64, pass full segments to `process_in_place` and any short
final segment to `finish`, which consumes the session.

### Message authentication

HMAC takes borrowed key and message bytes. The Cargo feature
`hmac-sha256-generate` enables both `Sha256::authenticate` and
`Sha256::authenticator`. To select one, use `hmac-sha256-generate-oneshot`
or `hmac-sha256-generate-stream` in the application manifest. Select
`hmac-sha256-verify` for constant-time tag verification. The standalone
SHA-256 digest has its own selector. Use the short-tag methods only when
the protocol specifies a tag below `MIN_TAG_BYTES` for that digest.

KMAC256 authenticates the tag length along with the message and customization
string. The `kmac256-generate` Cargo feature enables both generation forms.
Select `kmac256-generate-oneshot` or `kmac256-generate-stream` in the manifest
to choose one. Enable `kmac256-verify` to check received tags. Pick the tag
length by sizing the output slice, and pass the same customization to
verification. Use an empty slice when the protocol omits customization.
The regular methods accept tags of at least `MIN_TAG_BYTES`.

Choose AES-CMAC operations by key width. In a selector manifest,
`aes128-cmac-generate-oneshot` enables `authenticate` and its output-buffer
variants. `aes128-cmac-generate-stream` enables `authenticator` for messages
that arrive in chunks. `aes128-cmac-generate` enables both forms. Select
`aes128-cmac-verify` to compare the supplied tag in constant time. A mismatch
returns `Error::Invalid`. Use short tags only when the protocol specifies
them and limits failed verification attempts.

Select DES or TDEA CMAC with a `des`, `tdea2`, or
`tdea3` prefix and a `cmac-generate` or `cmac-verify` suffix. The full
tag is eight bytes. The `Des`, `Tdea2Key`, and `Tdea3Key` types accept
8-, 16-, and 24-byte keys, respectively. Append `-oneshot` or `-stream` to the
generation selector in an application manifest to enable just that form.
Call `set_chaining_value` before the first
nonempty update when the protocol specifies chained CMAC.

Select ISO 9797-1 in the application's `crypto.toml`. Selectors combine
`alg1-tdea2`, `alg1-tdea3`, or `alg3-tdea2` with `aligned`, `method1`,
or `method2`, and `generate` or `verify`.
Use `alg3-tdea3` for the three-key retail extension. For example,
`iso9797-alg3-tdea2-method2-generate` exposes `mac::iso9797::alg3_tdea2::Method2`
with both generation methods. Append `-oneshot` or `-stream` in a manifest
to enable just that form for a particular padding. The `aligned` selector
requires a nonempty message of complete blocks. With `aligned` or `method1`,
authenticate a fixed or separately authenticated length.

```toml
schema = 1
select = ["tdea2-cfb8-decrypt", "iso9797-alg3-tdea2-method2-verify"]
```

### AES with a runtime key width

Use `aes_dynamic` when a protocol or provisioned key selects the AES width at runtime.
Pick each width and operation in the application manifest. The Cargo features for
fixed-width AES stay available alongside them.

```toml
schema = 1
select = ["aes128-dynamic-block-encrypt", "aes256-dynamic-block-encrypt"]
```

`aes_dynamic::Key::new(key_bytes)` expands a 16- or 32-byte key for this build.
`key.encrypt_block(&mut block)` takes a 16-byte block. Other selectors use the same
`aes128-dynamic-`, `aes192-dynamic-`, or `aes256-dynamic-` prefix.

| Selector suffix                  | Rust call                                                |
| -------------------------------- | -------------------------------------------------------- |
| `block-encrypt`, `block-decrypt` | `Key::encrypt_block`, `Key::decrypt_block`               |
| `cbc-encrypt`, `cbc-decrypt`     | `Key::encrypt_cbc_in_place`, `Key::decrypt_cbc_in_place` |
| `cmac-generate`                  | `Cmac::new`, `update`, `finalize`                        |
| `cmac-verify`                    | `Key::verify_cmac`                                       |

CBC accepts complete blocks and updates the IV for the next chunk. Supply padding and
authentication at the protocol layer. CMAC generation returns a full 16-byte tag, and
verification checks a full tag in constant time. The state lives in the Rust value,
which clears the expanded key on drop. `Key::BYTES` and `Cmac::BYTES` report the storage
cost for the selected build.

### AES key wrap

Key wrap has four selectors per AES width. Append `kw-wrap`, `kw-unwrap`,
`kwp-wrap`, or `kwp-unwrap` to `aes128`, `aes192`, or `aes256`. The key wrap
methods return the written prefix of a caller-provided buffer. KW accepts key
data of at least 16 bytes in multiples of eight. KWP accepts nonempty
key data and pads it to a multiple of eight. Both add an eight-byte header.
Use the in-place methods to reuse the key data or ciphertext buffer.

With `aes128-kw-wrap` enabled, wrap a 16-byte key into 24 bytes of storage.

```rust
use tiny_crypto_rust::{keywrap::Aes128, Error};

fn wrap_key(kek: [u8; 16], key: &[u8; 16]) -> Result<[u8; 24], Error> {
    let mut wrapped = [0; 24];
    Aes128::new(kek).wrap_into(key, &mut wrapped)?;
    Ok(wrapped)
}
```

### Key derivation

HKDF lets a consumer select extraction, expansion, or combined derivation per
digest. Use `derive_into` to derive one output from a secret. Use `extract` and
`expand_into` when the protocol reuses a pseudorandom key. The extracted key
owns its bytes and clears them on drop. Use the multipart methods for a
secret assembled from borrowed slices, and size the output to the protocol's
key length.

For SP 800-108r1, select the HMAC digest or CMAC key width and the mode used
by the protocol.
Use `counter_into` with the fixed input split around the counter.
`feedback_into` takes the IV and fixed input, and `pipeline_into` takes the
fixed input. Both accept an optional counter width and placement. Enable
`kbkdf-fixed-input` to encode a label, context, and key length with
`fixed_input_into`. You can also pass fixed input supplied by the protocol.
The output slice sets the derived key length.

Each CMAC type takes an array reference with the required key length. The
`kbkdf-cmac-` selectors use the prefixes `aes128`, `aes192`, `aes256`, `des`,
`tdea2`, and `tdea3` followed by the mode. Select DES and TDEA CMAC derivation
in the application's `crypto.toml` for existing protocols. If a party that
knows the derivation key also chooses part of the fixed input or IV, use HMAC
or the CMAC key-control mitigations in SP 800-108r1 sections 4.1–4.3.

For the SHA-based one-step KDF, select the digest required by the protocol.
Pass the shared secret, encoded `FixedInfo`, and an output slice sized for
the derived key. Use `derive_parts_into` when the encoded context already
lives in multiple buffers.

Use `kdf::an10922` to derive an AES-128 or TDEA card key from the master key
and the card application's diversification bytes. The Rust type fixes the
size of both keys. TDEA preserves the master key version.

### Random generation

Append one of `sha1`, `sha224`,
`sha256`, `sha384`, or `sha512` to `drbg-hash-` or `drbg-hmac-`. Each selector
enables only that mechanism and digest. Select the corresponding hash or
HMAC feature separately to use its standalone API.

Implement `Entropy` around your platform's entropy source. It must meet the
security strength of the chosen generator and fill each requested buffer in
full. The generator borrows the source through reseeds and clears its own
state when dropped. The source becomes available for use again at that point.

```rust
use tiny_crypto_rust::{
    drbg::{hmac::Sha256, Options, PredictionResistance},
    Entropy, Error,
};

fn fill_session_key(entropy: &mut impl Entropy, key: &mut [u8; 32]) -> Result<(), Error> {
    let mut generator = Sha256::instantiate(entropy, Options::default())?;
    generator.generate(key, &[], PredictionResistance::Automatic)
}
```

With default options, instantiate draws its nonce from the source and
generation reseeds after the configured interval. Use
`PredictionResistance::Required` to reseed before a particular request after
enabling it in `Options`. A `Drbg` also implements `Entropy` for calls such
as EC and RSA key generation. [DRBG behavior and C configuration](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/drbg.md)

For CTR_DRBG, append `df` or `no-df` to `drbg-ctr-aes128-`, `drbg-ctr-aes192-`,
or `drbg-ctr-aes256-`. The feature enables the matching
`instantiate_with_df` or `instantiate_without_df` constructor in `drbg::ctr`.
With `no-df`, pass an empty nonce and use the default entropy length
of the AES key length plus 16 bytes. This is also the maximum length for
personalization and additional input.

The DRBG link examples run NIST known answers on the host. Pre-release CI
links them for RP2040, RP2350 Arm and Hazard3, and Cortex-M4F and checks the
linked symbols, flash size, and static RAM.

```sh
cargo run -p tiny-crypto-rust --features drbg-hmac-sha256 --example hmac-drbg-link
cargo run -p tiny-crypto-rust --features drbg-ctr-aes128-no-df --example ctr-drbg-link
```

### Elliptic curves

EC operations have an independent selector for each of `p192`, `p256` and `p384`.
Append `derive-public-key`, `validate-public-key`, `ecdh`, `ecdsa-verify-prehashed`,
`keygen` or `ecdsa-sign-random` to the curve name. For deterministic ECDSA, append
`ecdsa-rfc6979-sha1`, `ecdsa-rfc6979-sha224`, `ecdsa-rfc6979-sha256`,
`ecdsa-rfc6979-sha384` or `ecdsa-rfc6979-sha512`. The hash provider used by the RFC 6979
operation is private unless the corresponding standalone SHA feature is also selected.

Use the same operation suffixes in `crypto.toml` with `p521`, `brainpool-p256`,
`brainpool-p384`, or `brainpool-p512`. The `full` feature also enables these
operations.

For example, selecting `p256-ecdsa-verify-prehashed` and `p384-keygen` exposes P-256
verification and P-384 generation. Each curve module reports the required budget through
`work_units`. Callers supply aligned scratch through `KeyWorkspace`, `VerificationWorkspace`
or `SigningWorkspace`, and implement `Entropy` for key generation or randomized signing.

Run the P-256 example from the repository root. It hashes a signed payload,
verifies it with a provisioned public key, then checks that changing one byte
causes verification to fail.

```sh
cargo run --locked -p tiny-crypto-rust --features sha256,p256-ecdsa-verify-prehashed --example p256-verify-link
```

For firmware verification, hash the bytes specified by your update format and
verify the signature with the key your device already trusts. The example
uses an uncompressed SEC 1 public key and a 64-byte `r || s` signature. The
embedded probe measures verification starting with a precomputed digest.
[Verification stack measurements](rust-testing.md#check-stack-use-on-cortex-m4)

### RSA

#### Raw public and private operations

A hardware integration that needs only RSA public exponentiation can select
`rsa2048-raw-public` and use `rsa::rsa2048::PublicKey`. The key borrows
big-endian modulus and exponent bytes. Use `raw_workspace_words` and
`raw_work` to size scratch and work, then pass one modulus-sized
representative and output buffer to `apply_raw`. The scratch size is
available at compile time for fixed arrays. The protocol supplies the
encoding and handles validation of the result.

```sh
cargo run -p tiny-crypto-rust --features rsa2048-raw-public --example rsa-public-link
```

Select `rsa2048-raw-private` for full-width private exponentiation through
`rsa::rsa2048::RawPrivateKey`. The key borrows the private exponent so its
storage stays under the application's control. Supply cryptographic entropy
and a nonzero limit for blinding attempts. `raw_workspace_words` sizes a
fixed scratch array, and `raw_work` budgets for every allowed attempt. The
operation verifies the result before releasing it. The caller handles the
message encoding and clears its own private key storage.

For two-prime key import, borrow the key bytes through
`rsa::rsa2048::PrivateKeyComponents`. Select `rsa2048-validate-key` to check
the key equations, factor bounds, and primality with caller-provided entropy.
The work budget covers the supplied RNG-attempt limit for each factor.
Use `validation_work` and `validate_workspace_words` to size it.

Select `rsa2048-derive-crt` or `rsa2048-validate-crt` for CRT operations on an
already validated key. Derivation fills a `CrtComponents` buffer that clears
on drop. Validation borrows the three values through `CrtValues`.
Use the application manifest for corresponding widths other than RSA-2048.

#### PKCS #1 v1.5

For a hardware-backed PKCS #1 v1.5 signer, select
`rsa2048-pkcs1v15-encode-sha256` and call
`rsa::rsa2048::pkcs1v15::Sha256::encode` with the precomputed digest
and a modulus-sized buffer. The encoder writes the representative and
charges the work reported by `encode_work`. Select other width and digest
combinations in the application manifest.

```sh
cargo run -p tiny-crypto-rust --features rsa2048-pkcs1v15-encode-sha256 --example rsa-v15-link
```

Select `rsa2048-pkcs1v15-verify-sha256` to verify a precomputed digest with
`rsa::rsa2048::pkcs1v15::Sha256::verify`. Repeated checks with the same key
can use `rsa2048-pkcs1v15-verify-prepared-sha256` instead. Populate caller-owned
cache storage with `rsa::rsa2048::PreparedPublicKey::prepare`, then call
`Sha256::verify_prepared`. The cache and key bytes stay borrowed until the
prepared key is dropped. Scratch is reusable after each call. Use the
workspace and work sizing methods for the mode selected by your application.
Use the application manifest to select other width and digest combinations.

Run the prepared-key rejection probe on the host. Pre-release CI links it
for RP2040, RP2350 Arm and Hazard3, and Cortex-M4F.

```sh
cargo run -p tiny-crypto-rust --features rsa2048-pkcs1v15-verify-prepared-sha256 --example rsa-v15-prepared-link
```

Select `rsa2048-pkcs1v15-sign-sha256` to sign a precomputed digest with
`rsa::rsa2048::pkcs1v15::Sha256::sign` and validated private components.
Select `rsa2048-pkcs1v15-sign-crt-sha256` to call `Sha256::sign_with_crt`
with validated CRT values. Allocate `signing_workspace_words` scratch limbs
and a modulus-sized signature buffer. Use `signing_work` or `signing_crt_work`
with the attempt limit you pass to `rsa::Blinding::new`. The caller provides
cryptographic entropy for each blinding attempt. Other widths and digests
are available through the application manifest.

#### RSA-PSS

For an external PSS signer, select `rsa2048-pss-encode-sha256-mgf1-sha256`
and use `rsa::pss::Pss<256, Sha256, Sha256>`. The first hash identifies the
message digest and the second identifies the MGF1 hash. The modulus size
is in bytes. Pass a precomputed digest and salt from a cryptographic entropy
source to `encode`, then give the representative to your signer.
`MAX_SALT_BYTES` bounds the salt length and `encode_work` sizes the work
budget. Select other width and hash pairs in the application manifest, for
example `rsa3072-pss-encode-sha256-mgf1-sha384`.

Run the PSS encoding probe on the host. Pre-release CI links it for RP2040,
RP2350 Arm and Hazard3, and Cortex-M4F.

```sh
cargo run -p tiny-crypto-rust --features rsa2048-pss-encode-sha256-mgf1-sha256 --example rsa-pss-link
```

For verification, select `rsa2048-pss-verify-sha256-mgf1-sha256` for
`Pss::verify` or `rsa2048-pss-verify-prepared-sha256-mgf1-sha256` for
`Pss::verify_prepared`. Both use the expected salt length from the
signature policy. Use `verify_work` and `verify_workspace_words` for a
borrowed `PublicKey`. The prepared form uses `verify_prepared_work` and
`verify_prepared_workspace_words`, plus a `PreparedPublicKey` that keeps
the key bytes and caller-owned cache borrowed across checks.

Select `rsa2048-pss-sign-sha256-mgf1-sha256` for full-width PSS signing
or `rsa2048-pss-sign-crt-sha256-mgf1-sha256` for signing with CRT
values. Allocate `signing_workspace_words` scratch limbs and call
`signing_work` or `signing_crt_work` with the expected salt length and
blinding attempt limit. Pass those settings to `SigningOptions::new`
with your entropy source borrowed through `Blinding::new`. The source
supplies the salt before blinding. Zero salt bytes skip the salt request.

#### RSA-OAEP

Select `rsa2048-oaep-encrypt-sha256-mgf1-sha256` for public-key encryption.
`rsa::oaep::Oaep<256, Sha256, Sha256>` supplies the work and scratch sizes.
Pass the plaintext, protocol label, modulus-sized output, and a cryptographic
entropy source. The first hash controls message capacity.

Select `rsa2048-oaep-decrypt-sha256-mgf1-sha256` for full-width decryption or
`rsa2048-oaep-decrypt-crt-sha256-mgf1-sha256` for keys with CRT values.
Allocate at least `MAX_MESSAGE_BYTES` plaintext bytes. The returned slice
borrows the initialized prefix of that buffer. Pass the matching label and
blinding settings through `DecryptionOptions`. An empty label is `&[]`.
Use the application manifest for other width and hash pairs. RSA-1024
supports SHA-512 for MGF1 with a shorter message hash.

#### Key generation

RSA generation borrows caller-owned key buffers and a limb slice sized by `workspace_words`.
Use `minimum_step_work` to size each call to `step`. A successful `finish` returns the key
components after generation completes. With `step_until`, the application can request
cancellation between native work units. Dropping the generator clears retained candidates.

## Cards, certificates, and wire formats

### SCP01 and SCP02

Select `scp01` or `scp02` to use both roles in `tiny_crypto_rust::scp_tdea`.
For a smaller native build, select one of `scp01-host`, `scp01-card`,
`scp02-host`, or `scp02-card` in the application manifest. Supply one
`SessionStorage` per concurrent channel. A handshake or active stage borrows
that storage and wipes it on drop.

For explicit authentication, start `CardAuthentication` to obtain the card
cryptogram and pass it to `HostAuthentication::begin`. The host sends the
command from `external_authenticate`. The card verifies it with `accept`,
and the host calls `finish` with the received status. Implicit SCP02 starts
directly in `Host::implicit` or `Card::implicit` with a sequence counter and AID.

`Host::protect` and `Card::unprotect` exchange short APDUs through their data
fields. Append Le through the transport. A 260-byte destination can hold any
supported protected command. The SCP02 roles also support protected responses
and R-MAC. The host checks the status word and MAC from END R-MAC before
applying the final transition. [Rust exchange tests](../bindings/rust/safe/tests/scp_tdea.rs)

### Smart-card APDUs

Select `apdu-command` to encode a `Command` into a caller-owned buffer.
Choose `LengthFormat::Extended` only when the card advertises support.
Set the expected response length with `Command::expecting`.

Use the application manifest to select `apdu-response` for borrowed
response data, `apdu-status` for status classification, or `apdu-channel`
for a bounded exchange over your `Transport` implementation. A channel
borrows command scratch, follows GET RESPONSE, and counts every
transmission against the budget. The returned response borrows the
caller-owned response buffer. Dropping the channel clears its scratch.
`SHORT_COMMAND_SCRATCH_BYTES` covers every short command fragment.

### PIV and TWIC cards

Use the application manifest to select the card operations you need.

| Selectors                             | What they enable in `piv`                                                 |
| ------------------------------------- | ------------------------------------------------------------------------- |
| `piv-application`, `twic-application` | Read the properties in an existing SELECT response                        |
| `piv-status`, `twic-status`           | Interpret status words in the context of a command                        |
| `piv-select`, `twic-select`           | Select the application and borrow its properties from the response buffer |
| `piv-get-data`, `twic-get-data`       | Read a card object into caller-owned storage                              |
| `piv-link-state`                      | Inspect selection, access state, and the last completed status word       |
| `piv-verify-status`, `piv-pin-verify` | Query a PIV reference or submit a PIN under a retry floor                 |

For live commands, supply a `Transport`, `LinkWorkspace`, command scratch,
and a transmission budget. Pass a separate response buffer to SELECT and
GET DATA. When GET DATA or VERIFY is selected without its corresponding
SELECT capability, `prepare_piv` or `prepare_twic` selects the application
without returning metadata. TWIC uses strict version checks unless you
explicitly request version 01 Legacy compatibility. A `CardError::Status`
contains the card's status word. A transport failure can leave command
delivery uncertain. Dropping the link wipes command scratch.

Use `piv-catalog`, `twic-catalog-legacy`, or `twic-catalog-nexgen` to
look up object tags without opening a card session.

The readers under `piv::objects` handle card data you already fetched.
Use `piv-object-discovery` or `twic-object-discovery` to read the AID and
PIN policy with `Discovery::read`. Add `piv-object-discovery-pin-reference`
to choose the preferred PIN reference from authenticated card data.
`Chuid::read` takes an explicit profile. Select `piv-object-chuid` or
`piv-object-chuid-legacy` for the PIV application, including on TWIC cards.
Use `twic-object-chuid-signed` or `twic-object-chuid-unsigned` for the TWIC
application. The signed profiles retain the original segments for CMS
verification. [PIV and TWIC object reference](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/piv-card.md)

Use `piv-object-security` to read the Security Object map and its encoded CMS
value. Choose `piv-object-cbeff` for the biometric envelope,
`piv-object-cbeff-metadata` for its dates and format identifiers, or
`piv-object-cbeff-format` to classify identifiers independently. Verify the
signed data before using it for an access decision.

Select `piv-cvc-read` to read a complete secure-messaging certificate with
`piv::cvc::Certificate::read`. The result borrows the issuer, typed subject,
encoded public key, and signed bytes. Verify the chain and complete key
confirmation before trusting it.
[PIV CVC guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/piv-cvc.md)

Select `piv-cvc-verify-p256` for CS2 or `piv-cvc-verify-p384` for CS7, and
add `piv-cvc-verify-intermediate` when an intermediate is needed. To validate
the signer read from 5FC122, also select `piv-cvc-signer-authenticate` and
[its X.509 trust selectors](#x509-trust-anchors-and-paths). Decode the object using
`piv-object-certificate-sm-signer-decode` and pass its DER certificate to
`piv::cvc::authenticate_signer` with the expected profile and trust context.
Add `twic-cvc-signer-authenticate` to accept the TWIC content-signing OID pairs.
Use an accepted signer with `Chain::verify_authenticated`, then use that
verified card key for secure-messaging key confirmation.

An application with an external signer policy can use `piv::cvc::read_signer`
and `TrustedSigner::for_validated_certificate` with `Chain::verify`. Both
chain methods receive a `KeyWorkspace` and a signature-verification callback.

Choose `piv-sm-cs2` or `piv-sm-cs7` for secure messaging. Add `piv-sm-link`
to send protected APDUs. Construct the link with your transport and select PIV.
Pass the suite, eight-byte host ID, entropy and scratch to
`Link::with_secure_messaging`. Give it one closure to authenticate the CVC
and another to run commands on the protected link.
[Rust secure-messaging sessions](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/piv-sm.md#rust-sessions)

Choose `piv-key-proof-ecdsa-p256` or `piv-key-proof-ecdsa-p384` for ECDSA,
or a selector such as `piv-key-proof-rsa2048-pkcs1v15` or
`piv-key-proof-rsa2048-pss` for the card's RSA key. Select the application
with `piv-select` or `twic-select`. Give `Link::prove_key` the trusted
certificate for the slot, a `piv::key_proof::Workspace`, entropy, a work
budget, and a digest-signature verifier. Use `ProtectedLink::prove_key`
inside a secure session. Contactless PIV Authentication and Digital
Signature require an open VCI.

For the TWIC Part 3 v4 challenge, choose `twic-nexgen-key-proof-rsa2048-pkcs1v15`
or `twic-nexgen-key-proof-rsa2048-pss` and call `Link::prove_twic_nexgen_key`.
It hashes 127 fresh random bytes for Card Authentication (`9E07`). PSS also
draws a separate 32-byte salt. Select `NexgenRoute::TwicApplication` after
`select_twic`, or `NexgenRoute::PivAlternate` after `select_piv` and validation
of TSA issuance and the card's TWIC identifiers. On a protected PIV link,
`ProtectedLink::prove_twic_nexgen_key` uses the alternate route. Validate
the certificate and revocation status before proving key possession.

[PIV key proof rules](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/piv-card.md#key-proofs)

#### Federal PIV on one link

Enable `piv-federal-authenticate` with the PIV catalog and GET DATA, the slot
certificate decoder, CHUID and Security Object authentication, a Security
Object digest, UTC conversion, and a 9E proof algorithm. Call
`Link::authenticate_federal_piv` on contact. For contactless, establish
secure messaging and open VCI before calling the method on `ProtectedLink`.
Verify the PIN first if the Security Object covers PIN-gated data.

The method checks the signed CHUID and the digest of each mapped object,
then proves possession of the validated 9E key. Supply separate buffers for
9E, CHUID, and the Security Object. The other mapped objects share a response
buffer. Size it for the largest object and its framing. For a GZIP certificate,
supply DER storage and a decode budget. The certificate parsing limit also
caps decompression. Inspect the trust results for revocation coverage.

Select `piv-federal-authenticate-pin` to require 9A in the same transaction.
Verify the PIN on this link before calling. Set `Reads::piv_authentication`
to request 5FC105 acquisition, certificate and revocation checks, and 9A
proof. Supply a trust context with the transaction's evaluation time and
separate response and DER buffers for 5FC105. Select the 9A RSA padding when
the build enables RSA proofs. This phase binds the certificate
identifiers to the authenticated CHUID. A failed check prevents the combined
receipt. Read `AuthenticatedCredential::piv_authentication` for the accepted
9A certificate and its evidence report.

For per-key OCSP, select `x509-revocation-ocsp` and `x509-ocsp-verify`.
Call `authenticate_federal_piv_with_ocsp` on either link type and supply
`CertificateOcsp` with a separate response and descriptor slice for each
key you need to cover. The content signers still use the content trust
context and its CRLs. [OCSP coverage and limits](x509-revocation.md#authenticate-a-certificate)

To require a signed fingerprint or facial image during the same transaction,
select its `piv-biometric-authenticate-fingerprint` or
`piv-biometric-authenticate-face-piv` selector and its record reader
(`piv-object-fingerprint` or `piv-object-face`). Add `piv-cms-biometric`, the
CBEFF readers, and `tlv-read-iso7816`. Verify the PIN first. Use
`BiometricBuffer::new` with room for each complete GET DATA response,
including framing. Put the enabled buffers in `BiometricReads::fingerprint`
and `BiometricReads::face`, then build the request with
`reads.with_biometrics(biometrics)` and pass it to the Federal authentication
method. See [Biometric CMS authentication](#biometric-cms-authentication) for direct
record parsing.

Each requested object needs a Security Object mapping. The transaction checks
that digest and verifies the CBEFF signature against the authenticated CHUID.
Read `AuthenticatedCredential::fingerprint` or `face` for the borrowed record
to use in your application's holder match. With `piv-biometric-embedded-signer`,
use `BiometricBuffer::with_embedded_signer_trust` to allow a distinct signer at
the same evaluation time.

Apply your reader policy to unmapped objects. On a protected link, check the
CVC UUID against the authenticated CHUID when your policy requires an identity match.

### EAC card verifiable certificates

Select `eac-cvc-read` and call `eac_cvc::Certificate::read` with TLV limits
and one frame per constructed level. The result borrows the certificate,
including the complete signed body. Reuse the frames for the next read.

`eac-cvc-public-key` reads standalone `7F49` keys, including RI-ECDH.
`eac-cvc-extensions` iterates a `65` template's OIDs and encoded fields.
`eac-cvc-check-encoding` checks the signature and point widths using the
issuer key and, when needed, the subject's inherited EC domain. Signature
verification, trust and date checks belong to the caller.

### TLV framing

Enable `tlv-read-der` to read one definite-length element with `tlv::Der::read`.
`Element::encoded` and `Element::value` borrow the original bytes. The parser
stops at the next sibling. Compare the encoded length with the input length
when the protocol requires a single object.

Choose other TLV operations through the application manifest. A selector
takes the form `tlv-<operation>-<encoding>`. Each encoding exposes only its
selected methods.

| Operation | Method        | Use                                              |
| --------- | ------------- | ------------------------------------------------ |
| `header`  | `read_header` | Inspect the tag and length from a prefix         |
| `read`    | `read`        | Borrow the first definite-length element         |
| `cursor`  | `cursor`      | Iterate through definite-length siblings         |
| `tree`    | `read_tree`   | Read one element and check its nested boundaries |
| `walk`    | `walk`        | Visit every element in a complete field          |
| `stream`  | `stream`      | Visit elements from successive fragments         |
| `encode`  | `encode`      | Write one definite-length element                |

The encodings are `der` (`Der`), `ber` (`Ber`), `iso7816` (`Iso7816`),
`iso7816-zero` (`Iso7816Zero`), and `iso7816-zero-ff` (`Iso7816ZeroFf`).
For example, `tlv-tree-ber` and `tlv-cursor-iso7816-zero-ff` give you
`Ber::read_tree` and `Iso7816ZeroFf::cursor`. Use tree, walk, or stream for
indefinite BER. The padded ISO encodings skip padding between root elements
during cursor, walk, and stream operations.

Pass `Limits` for input bytes, value bytes, element count, and nesting.
Tree, walk, and stream use `Frames<N>` for nesting scratch. A stream
callback borrows its event bytes for the call. Wait for `finish` to succeed
before using the results of a streamed decode. TLV framing leaves typed
values and schema constraints for the caller to validate.

Use `tlv-encode-der` or another `tlv-encode-<encoding>` selector to write a
tag, length, and value into a caller-owned slice. `encoded_len` gives the
required capacity. For a constructed element, supply the encoded children
as its value.

### DER values and keys

Enable DER readers through the application manifest. `der-uint32`, `der-oid`,
and `der-bit-string` expose their respective typed readers. The `-contents`
selectors read or validate the contents of an IMPLICIT-tagged value.

Use `der-subject-public-key` for a SubjectPublicKeyInfo. Its algorithm OID,
optional parameter element, and byte-aligned key payload borrow the input.
`der-rsa-public` and `der-rsa-private` read the raw PKCS #1 key structures.
`der-private-key-info` reads a PKCS #8 container. `der-rsa-key-read` also
decodes its RSA components and checks any embedded public key. The resulting
key fields borrow the original secret input.

`der-rsa-key-signature-check` checks a proposed RSA signature scheme against
the encoded restrictions of a PKCS #8 key. It selects no signing or digest
operation. Validate key mathematics and apply application policy before use.
See the [selector registry](https://github.com/mistial-dev/tiny-crypto-c/blob/master/bindings/rust/sys/capabilities.toml) for the
other DER value and signature readers.

### Credential identifiers and barcodes

`fascn-read` decodes a 25-byte FASC-N to numeric fields. `fascn-write`
restores the decimal widths and writes parity and checksum. For TWIC NEXGEN,
select `twic-uuid-read`, `twic-uuid-write`, or `twic-uuid-match` to work with
the UUID or compare it with the three corresponding FASC-N fields.

Enable `aamva-subfile` and `aamva-field` to find a text field in an AAMVA
barcode payload. For a TWIC Privacy Key, look for subfile `ZT` and field
`ZTA`, then call `credentials::twic::PrivacyKey::from_barcode` with
`twic-tpk-barcode` enabled. The card container and unwrapped C0/C1/C2
fields use `twic-tpk-card` and `twic-tpk-contents`, respectively. Dropping
`PrivacyKey` clears its owned bytes. Keep the original source private and
clear it when you no longer need it.

Select `twic-object-encrypt` or `twic-object-decrypt` for in-place TWIC
private-object encryption. Both work with a `PrivacyKey` created from raw
key bytes or read using a selected container parser. For encryption, reserve
the capacity reported by `PrivacyKey::encrypted_len`. Decryption checks
and clears PKCS#7 padding. Verify the recovered object's signature and
apply credential policy before using its contents.

### LDS security objects

`lds-read` reads a DER security object and borrows its original encoding.
Use `lds-read-content` for the enclosing BER OCTET STRING. A fragmented
value uses caller-owned scratch to join its chunks. Both readers expose
the declared digest algorithm, group numbers, and version.

Select `lds-hash-find` to look up a group's digest. Enable one or more
`lds-hash-check-sha*` selectors to hash ordered data pieces and compare
them with a declared group digest. The functions in `lds` that accept DER
directly work in lookup-only and check-only builds. Pass `Limits`,
`Frames<N>`, and `WorkBudget` to bound processing. Authenticate the CMS
and associate group numbers with the correct bytes before using a match.

### CMS SignedData

Use `piv-cms-chuid` or `piv-cms-security` to check a card's CMS profile with
`piv::signed_objects`. `ChuidCms` checks a detached envelope and borrows its
embedded signer certificate. `SecurityCms` checks the attached envelope and
borrows the original OCTET STRING. Add the matching card object reader to
use `ChuidEnvelope` or `SecurityEnvelope` directly on a card response.

These views carry the original encoding into signature and trust validation.
Check the signer policy, certificate path and revocation evidence before using
the content. For a Security Object, establish its CHUID signer binding and
reconcile the outer map with the signed LDS groups before comparing object
hashes. Add `piv-cms-twic-oids` and select `AttributeOids::PivTwic` for the
paired TWIC identifiers. With `cms-verify-ber`, select `SignerEncoding::Ber`
for BER envelopes or `AttributeEncoding::BerDefiniteOrder` for definite BER
signed attributes.

Use `cms-signers-der` or `cms-signers-ber` to read a SignerInfo with
`cms::read_signer_info` or iterate a signer set with `cms::Signers::new`.
The signature and attribute bytes borrow the original encoding.

Use `cms-attributes-der` or `cms-attributes-ber-definite` to check a signer's
`signedAttrs` with `cms::read_signed_attributes`. Select the CMS, PIV, or
PIV and TWIC OID policy explicitly. Match `content_type_oid` to the envelope
and compare `message_digest` with the hash of the content. Verify both
slices in `signature_input` in order, and establish signer trust separately.

Select `cms-signed-data-der` for `cms::read_signed_data_der` or
`cms-signed-data-ber` for `cms::read_signed_data_ber`. The BER reader
accepts indefinite lengths and constructed OCTET STRING content. Both
take a complete ContentInfo, `tlv::Limits`, caller-owned `tlv::Frames`,
and a remaining work budget.

The result borrows the original content, certificate and revocation
collections, digest algorithms, and signer set. Detached content is
`None`. Embedded content keeps its OCTET STRING encoding. These readers
check the envelope and SignedData version. Verify signatures and signer
trust separately before accepting the content.

Use `cms-verify-content-sha256` or the equivalent selector for your hash
to authenticate a signer over content bytes. If you already have the
content digest, use `cms-verify-digest`. Add a digest-mode hash selector
such as `cms-verify-digest-sha256` to authenticate signed attributes.
Enable `cms-verify-ber` and choose `SignerEncoding::Ber` for a BER
SignerInfo. DER signed attributes remain the default.

Use `cms-signer-path-sha256` or the matching hash selector to authenticate one
prehashed SignerInfo and build its path to a configured anchor. Pass the optional
embedded CertificateSet and a `CandidateSource`, which can come from a snapshot
reader. Provide path scratch, a candidate index, and signature scratch for BER
chunks. The callback receives a CMS digest or a certificate's original signed
bytes and can use one `NativeVerifier` for both. Check the envelope's
`digestAlgorithms` and content type before computing the digest. Check revocation
separately. [CMS guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/cms.md)

Use `cms-signed-data-path-sha256` or the matching hash selector when you have
the complete SignedData envelope. Pass the expected content type, the signer
index, and a slice of `MessagePart` values for detached content to
`cms::path::validate_signed_data`. For attached content, pass an empty slice.
The function checks the digest listing, hashes the content, and uses the same
candidate source, workspaces, and verifier as the prehashed workflow. DER is
the default. Select `cms-verify-ber` and set `SignerEncoding::Ber` to accept BER
framing, including constructed attached content.

Select the SignedData hash and `x509-trust-validate` with its CRL dependencies
to use `cms::path::trust::authenticate_signed_data`. The trust context supplies
the signer certificate policy, candidates, trust anchors, evaluation time and
CRL evidence rule. Put CRL signer certificates and their issuers in the
context's source, including any that also appear in the envelope.
Set `PathOptions::policy_requirement` to `PolicyRequirement::Explicit` when
the application requires an explicit valid certificate policy.

Pass the envelope, expected content type, signer index and detached parts
with CMS and X.509 scratch. One budget covers content, signatures and CRL
resolution. The accepted value preserves the exact envelope and content
inputs together with the verified signer and evidence decision. For a card
credential, apply its object profile and signer requirements too.

Build a `SignerVerification` from one encoded SignerInfo, its enclosing
content type, and a `PublicKey`. Get the key from your application or
enable the matching certificate or public-key reader. Call `verify_content`
with `Content::Bytes` or the envelope's `Content::EncodedOctets`, or call
`verify_digest` with the precomputed digest. Pass a `SignatureWorkspace`
and a mutable `SignatureBudget` to either method. The signature callback
borrows its digest, signature, and key for one call. For the built-in
verifier, select `x509-signature-native-digest` and the matching key and
signature operations, then call `NativeVerifier::verify_digest` from the
callback. Check signer identity, certificate trust, and the envelope's digest
algorithms before accepting the content.
[CMS guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/cms.md)

### X.509 public keys

Select `x509-public-key-ec` to read EC SubjectPublicKeyInfo with
`x509::read_public_key`. Other choices are `x509-public-key-rsa`,
`x509-public-key-rsa-pss`, `x509-public-key-dsa`, and the Ed25519,
Ed448, X25519 and X448 variants of the same selector. Add
`x509-public-key-unknown` to retain unknown algorithm identifiers.
The reader borrows the encoding and rejects excluded key types.
For EC, it checks point encoding and size for known curves. A separate
key validation operation checks curve membership.

### X.509 certificates

Select `x509-certificate-read` to parse a complete DER certificate with
`x509::read_certificate`. Pass `tlv::Limits` and a
`CertificateWorkspace<DEPTH, EXTENSIONS>` with one frame per constructed
level and one slot per extension. The result borrows the original signed
bytes, names, extensions, and public-key data. The workspace can be reused
while that view is live. Verify the signature, validity, trust path, and
applicable revocation policy before relying on the certificate.

### X.509 trust anchors and paths

Choose `x509-trust-anchor-certificate`, `x509-trust-anchor-tbs-certificate`
or `x509-trust-anchor-info` for the matching RFC 5914 representation.
`x509-trust-anchor-from-certificate` derives an anchor from a certificate.
Configure trust in the resulting anchor before using it to validate certificates.

Use `x509-path-validate` when you already have the ordered chain and a
trusted anchor. Supply the anchor-issued certificate first and the target
last. Use `PathCapacity::storage_len` to size the caller-owned arena, then
pass a signature verifier to `x509::path::validate`. Check revocation
separately.

Use `x509-path-discover` when the caller has an unordered pool of candidate
certificates and locally trusted anchors. Wrap each anchor in an
`AnchorRecord`, pass the two slices as a `CandidateSource`, and provide
a `SearchWorkspace<N>` and validation arena to `x509::path::discover`.
The verifier may see several candidate paths. The result borrows the source
bytes and both workspaces and identifies which anchor accepted the path.
[Path validation guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-path.md)

Use `x509-path-discover-source` when lookup belongs to your application.
Implement `CertificateSource` for a stable view of the candidate and anchor
records, then pass it to `x509::path::discover_from_source`. This lets the
builder borrow memory-mapped certificate bytes without a separate array of
candidate spans. Charge any additional lookup work through `SourceBudget`.

Select `x509-store-snapshot` when you need to replace the configured anchors while
a validation is using them. Pass at least two caller-owned slots to
`x509::store::Store::new`. Authorize and persist the change, then publish against
the revision you authorized. Pass `reader.records()` from `Store::acquire` to
`x509::path::discover` when both capabilities are enabled. Keep the reader until
you finish using the result. Its slot becomes reusable once all readers of the
retired snapshot drop. The Rust store borrows its record arrays and their DER
until you finish using the store.
[Certificate store guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-store.md)

### Card certificate profiles

Select `piv-certificate-profile` to check PIV, PIV-I or CIV certificate
identifiers and key purpose with `piv::certificate_profile::read`.
Select `twic-certificate-profile` to add TWIC Legacy and NEXGEN reader
rules. For PIV Authentication (9A), pass the card GUID from the
authenticated CHUID. For Card Authentication (9E), the result supplies
the exact card-authentication EKU to require in path validation.
The result also retains the encoded FASC-N OID when present.
Use `piv::certificate_profile::civ_content_signing_policy_oid` when a CIV path
must require the CertiPath `id-civContentSigning` policy.

Use a `CertificateWorkspace` for the DER read. The returned fields borrow
the original certificate, so you can reuse the workspace. Check trust,
revocation and any required proof of possession separately.
[Card certificate checks](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/piv-card-check.md#retained-certificates)

### CHUID authentication

Select `piv-chuid-authenticate`, a signed CHUID reader such as
`piv-object-chuid`, a card certificate profile, `piv-cms-chuid`, and the
[CMS trust selectors](#cms-signeddata) for your
digest and signature provider. For TWIC, add `piv-cms-twic-oids`. Use
`ChuidProfile::PivSp80073_4` for its PIV application and
`ChuidProfile::TwicSigned` for its TWIC application.

First check the 9E certificate profile, then use
`piv::chuid_authentication::authenticate_card_certificate` under card
certificate trust. Use `authenticate_card_certificate_with_ocsp` when
you have target OCSP evidence and selected both OCSP capabilities.
Call `piv::chuid_authentication::authenticate` with the
accepted card and a content-signer context at the same time. This checks
the date, binds the CHUID identifiers to the card, and verifies the
original detached bytes and the embedded signer's policy, path and CRL
evidence. Caller policy must allow the required PIV content-signing
policy, and any explicit signer EKU must match the certificate's OID. The result
borrows the CHUID and content trust. A live-card decision can then require a
fresh key proof.

### TWIC Legacy authentication

Select `twic-legacy-authenticate-live` with `twic-get-data`, `piv-get-data`,
`piv-object-certificate-slot-read`, and the Legacy PIV and signed TWIC CHUID
readers. Add TWIC certificate and CHUID trust, Security Object authentication,
CCL snapshot and freshness, Unix time, and
`piv-key-proof-rsa2048-pkcs1v15`. Select the SHA-1 or SHA-256 CMS and Security Object digest
operations your credentials require.

Begin on the selected Legacy TWIC application and call
`Link::authenticate_twic_legacy`. It reads the signed and unsigned CHUID,
fingerprint and Security Object, then selects the PIV application on the same
link and reads its signed CHUID and plain DER 9E certificate. Both signed CHUIDs
must match the same FASC-N and GUID. The Security Object must cover the original
values of all three required TWIC data objects. A fresh PIV 9E proof with
RSA-2048, SHA-256, and PKCS #1 v1.5 completes the transaction. The link remains
on the PIV application.

Use the held CCL and two clock samples as described below. The default
receipt attests the stored encrypted fingerprint bytes.

To verify the stored fingerprint signature, add `twic-object-decrypt`,
`tlv-read-iso7816`, and `piv-biometric-authenticate-fingerprint` with the
[biometric CMS and record readers](#biometric-cms-authentication).
Pass `(reads, fingerprint)` to `Link::authenticate_twic_legacy_with_fingerprint`.
The `Fingerprint` contains the Privacy Key and a plaintext buffer large
enough for the encrypted BC value, including padding. The reader checks the
original LDS digest first, then decrypts and authenticates the CBEFF record
against the TWIC CHUID. It accepts SHA-1 and SHA-256 under the selected CMS
policy. This uses the same card exchanges as the default call.

Read `LiveCredential::fingerprint` for the authenticated stored record. Wipe
the plaintext buffer after use and after errors. With `piv-biometric-embedded-signer`,
you can supply explicit trust for a distinct embedded signer. Leave that trust
unset to require the CHUID signer. Live biometric matching remains an
application step.

The Legacy route can use the same `Scratch::card_ocsp` option described
below for its PIV application 9E certificate.

### TWIC NEXGEN authentication

Select `twic-nexgen-authenticate` with the TWIC CHUID and SHA-256 CMS trust
workflow, a NEXGEN 9E proof algorithm, `x509-time-unix`, and the CCL
snapshot and freshness selectors. Enable either `twic-select` or
`twic-get-data` to select the TWIC application. With
`Link::authenticate_retained_twic_nexgen`, supply the unmodified certificate
DER and signed CHUID from your own reads. This step binds them to a fresh
9E proof. Check the rest of your application's required evidence before
using this result for access.

`twic-nexgen-authenticate-live` reads the uncompressed 9E certificate,
signed CHUID and Security Object on the current link. Add
`twic-get-data`, `twic-object-certificate-read`, `piv-security-authenticate`
and `piv-security-digest-sha256`. The operation checks the LDS digest over
the exact signed-CHUID response value. To require a signed fingerprint or
face, add its biometric authentication selector, `twic-object-decrypt` and
`tlv-read-iso7816`. Pass its response and plaintext buffers and the card's
Privacy Key. Each required biometric must match its signed digest before
decryption and CBEFF signature verification. The receipt covers the specified
evidence subset and the live 9E proof. The plaintext buffers hold the
decrypted biometric data and remain under the caller's control.

To permit a distinct signer embedded in a required biometric object,
select `twic-nexgen-authenticate-live-embedded-biometric-signer` and
`piv-biometric-embedded-signer`. Set that object's
`BiometricBuffers::embedded_signer_trust` to its trust context at the same
evaluation time as the credential. With an unset context, the workflow
requires the object to omit the certificate and use the CHUID signer.

For a TWIC application that marks 9E as GZIP, add
`twic-nexgen-authenticate-live-gzip` and `twic-object-certificate-decode`.
Supply `LiveReads::certificate_gzip` with a separate DER buffer, GZIP
workspace and work budget. The receipt borrows the exact decoded DER used
for trust and proof. Leave `certificate_gzip` unset for plain certificates.
This compatibility applies to the TWIC application. TWIC Part 2 v5
section 4.2 excludes GZIP in a TWIC card's PIV application.

Authenticate the CCL download and bind its publication metadata to its
packed bytes before placing it in a `SnapshotStore`. Give both trust
contexts the same sampled evaluation time. The clock supplies that sample
at entry and current time after proof. The workflow checks CCL freshness
and cancellation twice and rejects a superseded snapshot. The receipt
records certificate and CHUID decisions at the original evaluation time.

Select `x509-revocation-ocsp` and `x509-ocsp-verify` to provide an OCSP
response for 9E in `Scratch::card_ocsp`. This fits both retained and
on-link NEXGEN authentication. The card trust context still checks CRLs,
and the workflow still checks the held CCL. [OCSP coverage and limits](x509-revocation.md#authenticate-a-certificate)

### Biometric CMS authentication

In the application manifest, add `piv-cms-biometric` and the CBEFF envelope,
metadata and format readers to the CHUID profile. Select
`piv-biometric-authenticate-fingerprint`, `piv-biometric-authenticate-face-piv`,
or `piv-biometric-authenticate-face-twic` with its record reader. Pass the exact
CBEFF bytes from the biometric object's BC value to
`piv::biometric_authentication::authenticate`. Remove any application-level
encryption before giving the reader those bytes. The operation checks the
CBEFF format and validity, binds the signed identifiers to the CHUID and
verifies the detached signature over the original header and record.

An omitted signer certificate uses the authenticated CHUID's signer and
trust context. To accept a separately trusted signer, select
`piv-biometric-embedded-signer` and supply the trust context at the same
evaluation time. The embedded signer must use a different key and satisfy
the card profile's content-signing policy.

### Security Object authentication

Add `piv-security-authenticate`, `piv-object-security` and `piv-cms-security`
to the CHUID profile. Pass the authenticated CHUID to
`piv::security_authentication::authenticate` with the original Security
Object. The operation verifies the attached LDS content under the CHUID's
exact signer and trust context, then checks that the outer map and LDS
declare the same group numbers. The outer map sits outside the CMS signature.
Contiguous content borrows the original bytes. For constructed BER with
multiple chunks, the encoded OCTET STRING length is sufficient join space.

Add a `piv-security-digest-sha*` selector to the application manifest for
each LDS hash you accept.
The CMS signature and LDS hashes select their algorithms independently.
Call `check_digest` with the application container ID and its exact value
bytes, without the outer tag and length. For TWIC printed information
supply the decrypted value. A match compares one container against the
signed digest at the group named by the outer map. Apply the credential
profile's required container and identity checks before accepting a card.

### X.509 certificate revocation lists

Select `x509-crl-read` to read a DER CRL with `x509::read_revocation_list`. The result
borrows the signed bytes, issuer and optional lists. Add `x509-crl-extensions`
to decode the Extensions sequence with `x509::read_crl_extensions` and an
`OidWorkspace`. Both readers use caller-owned `tlv::Frames` and a remaining
work budget. Check the signature, issuer trust, freshness and scope before applying a CRL.
[CRL parsing](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-crl.md)

Select `x509-crl-index` to append DER CRLs to `x509::crl_index::Index`. Give
it one caller-owned `RecordSlot` per CRL. `push_der` uses a
`CertificateWorkspace` and work budget. With CRL preparation selected,
`push_prepared` borrows an existing `PreparedCrl`. Keep the input DER and
prepared records alive while the index uses them. Indexing records CRL
extension policy. Check signatures, issuer authorization, freshness and
scope before applying a record.

Use `x509-crl-prepare-sha256` to scan an in-memory CRL for a batch of certificate
issuer and serial pairs. Choose the hash selectors that match the CRLs you
accept. Set up `crl_preparation::Storage` with `State::units()` aligned entries,
a metadata buffer, and one match slot per target. Supply a read window,
entry and issuer buffers, parsing workspace, and Name scratch in
`crl_preparation::Scratch`. Keep the target descriptors, their issuer and
serial bytes, and the retained storage alive while using the record. Reuse
the input buffer and scan scratch once preparation returns.

Select `x509-crl-prepare-source-sha256` to scan from flash or a file with a
small read window. Implement `x509::crl_preparation::source::Source` for a
fixed view of the data. `Preparation::begin` reads the CRL metadata.
Call `step` with entry and byte bounds until it reports `Progress::Complete`,
then call `finish`. Refill the work budget after `Progress::NeedsWork`.
A short read, storage failure or exhausted limit during the scan ends the job.

The source and scan scratch are reusable after `finish`. The same prepared
record type works with signature verification, indexing, and revocation.
Memory and source operations select their accepted hash algorithms separately.

Add `x509-crl-verify-prepared` alongside the preparation hash selectors.
Call `PreparedCrl::verify_signature` with the signer's `PublicKey`, a
`SignatureBudget`, and a callback that verifies the prehashed signature.
The callback can call `NativeVerifier::verify_digest` when you enable its
algorithm, key size, and hash selectors. Check signer authorization,
extension policy, freshness and scope before using a match.

For a whole path, add `x509-crl-resolve` with `x509-crl-index` and
your certificate source selector. Use `x509::revocation::discover` with
`x509-path-discover` for arrays, or `discover_from_source` with
`x509-path-discover-source` for callbacks. Both retain the path, source, anchor
and evaluation time for `HeldPath::check_crls`.
[Path revocation guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-revocation.md#rust)

Add `x509-trust-validate` to discover a path and check CRL evidence in one
operation with `x509::trust::Context::authenticate`. The caller chooses
whether missing current evidence prevents acceptance.
[Certificate authentication](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-revocation.md#authenticate-a-certificate)

### X.509 extensions

Use `x509-extension-iterate` to walk the encoded Extensions sequence
while preserving unknown OIDs. Select the decoders you need for key
identifiers, name constraints, key usage or certificate policy. Each
takes the bytes inside the extension's OCTET STRING. Policy and
extended-key-usage readers use an `OidWorkspace` sized for the list.
Consume a reader through its end to check every entry.

### X.509 names and constraints

Select `x509-name-distinguished-read` to walk a DER Name with
`x509::name::DistinguishedName`. Each RDN gives access to its attributes,
whose OIDs and values borrow the input.

Use `x509-name-general-read` for a complete GeneralNames sequence such as
subjectAltName, or `x509-name-general-contents-read` when an implicit tag
already supplies the sequence contents. Use `x509-name-subtree-read` for a
permitted or excluded GeneralSubtrees list from a NameConstraints extension.
Pass `tlv::Frames` to these readers for constructed nesting and consume
each reader through its end.

`x509-name-equal` compares DER distinguished names. `x509-name-within`
checks whether a distinguished name has a given subtree prefix. Both use
caller-owned `NameWorkspace` and a remaining work budget.
`x509-name-general-within` checks one GeneralName against one subtree.
`x509-name-constraints-check` applies one issuer's permitted and excluded
lists to one name. Add `x509-extension-name-constraints` to decode those
lists from a certificate extension.

### X.509 signature providers

Select `x509-signature-certificate` to verify the original TBSCertificate,
`x509-signature-message` to verify ordered message parts, or
`x509-signature-digest` to verify a precomputed digest. These operations
accept a verifier closure that checks the key and algorithm and performs
the cryptographic verification. Give the call a `SignatureBudget` for
input processing and provider work. A certificate-only verifier can
parse and verify DER in one call. To parse or inspect a certificate
separately, add `x509-certificate-read`.

Select `x509-signature-native-message` or `x509-signature-native-digest`
to use the library's built-in verifier. Add the concrete curve or RSA
verification tuple and any digest features the operation needs.
`NativeVerifier` owns scratch sized for those selected operations and
can be reused. Pass its verification method as the closure in a
certificate-only build.

Select `key-challenge-ecdsa` to prove possession of a private key over a
fresh digest. Prepare a challenge in `x509::challenge::Workspace` with a
trusted public key and secure entropy. Send `Pending::input` to the signer,
then consume `Pending` with the DER signature and a verifier. Dropping a
pending challenge clears its storage. Add `x509-signature-native-digest`
and the matching EC verification selector to verify with `NativeVerifier`.

For RSA, choose `key-challenge-rsa-pkcs1v15` or `key-challenge-rsa-pss` and
the matching encoding selector, such as `rsa2048-pkcs1v15-encode-sha256`.
`Pending::input` supplies the encoded message for a raw RSA private-key
operation. The verifier checks the resulting signature over the retained digest.

### X.509 calendar operations

`x509::UtcTime::new` validates Gregorian UTC fields. Select
`x509-time-check` for calendar validation alone, `x509-time-compare`
for sorting, `x509-time-unix` for signed Unix seconds, or
`x509-time-valid-at` to check an inclusive validity interval. These
operations work without DER or certificate parsing.

### OCSP requests and responses

Use `x509-ocsp-request` to write an unsigned request when you already have the
issuer hashes and serial number. If you have the DER certificate and issuer
key, select `x509-ocsp-request-from-certificate-sha256` and use
`x509::ocsp::CertificateRequest`. Select the SHA-1 variant for a responder
that requires it. Both accept an empty nonce or 32 to 128 random bytes.
Pass a `PathWorkspace` and a work budget to `CertificateRequest::encode`.
If you call `encoded_size` first, budget for parsing and Name comparison twice.

Use `x509-ocsp-read` and `read_response` to inspect response fields with
`tlv::Frames`. Use `x509-ocsp-verify` and `ResponseToVerify::verify` to
authenticate the response against the issuer from a validated certificate
path. Pass a `PathWorkspace`, a work budget, and a signature verifier.
Verification checks the CertID, responder authorization, freshness, and
any expected nonce. You can reuse the scratch when verification returns.
The result borrows a delegate certificate from the response or a supplied
candidate. For `GoodPendingResponderRevocation`, check that delegate's
revocation status before relying on the response.
To combine nonce-free OCSP responses with CRLs, add `x509-revocation-ocsp`
to an `x509-crl-resolve` and `x509-ocsp-verify` profile. Call
`HeldPath::check_revocation_with_ocsp` with one response slot per held
certificate, in path order.
[Held-path revocation guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-revocation.md#use-ocsp-responses-on-a-held-path)

[OCSP guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-ocsp.md)

### TWIC canceled card lists

Use `twic-ccl-row` to decode one record, `twic-ccl-stream` to stage records
from chunks, or `twic-ccl-csv-lookup` to validate and search a complete CSV.
For repeated lookups, `twic-ccl-index-memory` opens a sorted packed image,
while `twic-ccl-index-source` uses a `KeySource` that reads keys on demand.
Both bound the number of reads per lookup.

Use `twic-ccl-freshness` to enforce the publication floor and maximum age.
With `twic-ccl-snapshot`, give `SnapshotStore` two or more caller-owned slots
and stage a packed image with `prepare`. Add `twic-ccl-index-source` to
stage a `KeySource` with `prepare_source`. The store borrows each source for
its lifetime. A reader becomes stale after replacement and keeps its slot
until you drop it. Authenticate the download, check freshness, and persist
the verified list and publication floor before publishing. The store
operates on one thread. [List storage and publication](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/twic-ccl.md)

### GZIP decompression

Select `gzip-decode` and call `gzip::Workspace::decode` with complete GZIP
members, caller-owned output, and a `gzip::WorkBudget`. The output buffer
holds the DEFLATE history and must fit the entire result. Each member's
CRC32 and decoded size are checked before the returned slice is available.
Invalid input and exhausted limits clear the output. You can reuse the
workspace after the call.
