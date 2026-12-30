<!-- SPDX-FileCopyrightText: The CORE Group -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hardware acceleration

Applications call the normal tiny-crypto-c API. Hardware selection happens when
building the library, so callers do not manage AES or hash peripheral registers.
The software implementation is the default. Enabling a hardware switch requires
the corresponding platform functions at link time.

| Switch                           | Required platform functions                                | Accelerated public work                                                |
| -------------------------------- | ---------------------------------------------------------- | ---------------------------------------------------------------------- |
| `TC_AES_HARDWARE_BLOCK`          | `TC_crypto_hal_aes_encrypt_block`                          | AES encryption blocks, including software CBC and CMAC's AES primitive |
| `TC_AES_HARDWARE_CBC_ENCRYPT`    | `TC_crypto_hal_aes_cbc_encrypt`                            | Whole-buffer CBC encryption                                            |
| `TC_AES_HARDWARE_CBC_MAC`        | `TC_crypto_hal_aes_cbc_mac_update`                         | Batches of complete CMAC message blocks                                |
| `TC_AES_HARDWARE_DECRYPT_BLOCK`  | `TC_crypto_hal_aes_decrypt_block`                          | AES decryption blocks, including software CBC's block primitive        |
| `TC_AES_HARDWARE_CCM`            | `TC_crypto_hal_aes_ccm_seal`, `TC_crypto_hal_aes_ccm_open` | AES-CCM authenticated encryption and decryption                        |
| `TC_SHA256_HARDWARE_DIGEST`      | `TC_crypto_hal_sha256_digest`                              | One-shot `TC_SHA256_digest`                                            |
| `TC_SHA512_HARDWARE_DIGEST`      | `TC_crypto_hal_sha512_digest`                              | One-shot `TC_SHA512_digest`                                            |
| `TC_HMAC_SHA256_HARDWARE_DIGEST` | `TC_crypto_hal_hmac_sha256`                                | One-shot HMAC-SHA-256 generate and verify                              |
| `TC_HMAC_SHA512_HARDWARE_DIGEST` | `TC_crypto_hal_hmac_sha512`                                | One-shot HMAC-SHA-512 generate and verify                              |
| `TC_EC_HARDWARE_ECDH`            | `TC_crypto_hal_ecdh`                                       | ECDH key agreement on supported curves                                 |
| `TC_EC_HARDWARE_ECDSA_VERIFY`    | `TC_crypto_hal_ecdsa_verify`                               | ECDSA digest verification on supported curves                          |

The declarations and buffer contracts are in
[`crypto_hal.h`](../src/tiny_crypto/crypto_hal.h). Select only the hooks that
have an adapter in the target build. All compilation units and consumers of
their contexts must use the same generated configuration, ABI and library
revision. For direct-source builds, add the adapter source to the source list.
For CMake builds, link an adapter object or library into the final application.

## Adapter contract

Each adapter checks key width, buffer requirements and platform availability
before changing any output. Return `TC_RESULT_UNSUPPORTED` only when no output
or chaining state has changed. This lets the library use its software path for
that operation. Return another failure after a peripheral error or partial
write. The library then reports failure and does not retry with software on
possibly modified data. The SHA-256 one-shot keeps its caller's digest
unchanged on failure; AES output is cleared as specified by its public API.

Before it calls an EC hook, the library checks that the public key is on the curve and that the ECDH
private scalar is in `[1, n - 1]`. The ECDSA adapter checks the range of `r` and `s`. An EC hook
returns `TC_OK`, `TC_MISMATCH` or `TC_RESULT_UNSUPPORTED`, and the library reports any other status
as `TC_EC_ERROR`.

An adapter must serialize access to a shared peripheral, release it on every
exit, and keep borrowed key and input pointers only for the duration of the
call. Hardware keys, IVs, temporary buffers and peripheral registers need
cleanup before releasing that ownership. The six AES functions, for encryption
blocks, decryption blocks, CBC encryption, CBC-MAC, CCM seal and CCM open,
take a raw AES key of 16, 24 or 32 bytes. An adapter can return
`TC_RESULT_UNSUPPORTED` for widths the chip cannot execute. CBC input length is
a whole number of
blocks; the adapter updates the IV only on success. The CBC-MAC function reads
complete blocks without changing them and updates the 16-byte chaining value
only on success. Select the hooks independently. With only
`TC_AES_HARDWARE_BLOCK=1`, CBC and CMAC stay in the library's software mode
code but use accelerated AES blocks. With only the CBC or CBC-MAC hook enabled,
other AES operations use software. `TC_AES_HARDWARE_DECRYPT_BLOCK` and
`TC_AES_HARDWARE_CCM` are independent of the three encryption hooks.

The hooks cover only the work in the table. AES modes without a
direct hook continue through the existing software code or a block hook,
according to their implementation. Streaming SHA-256 and HMAC-SHA-256 remain
software operations. Streaming SHA-512 and HMAC also remain software.
Do not infer that enabling a hook accelerates a whole
protocol or changes its framing, padding or authentication policy.

## Platform integration

The [Flipper AES1 adapter](flipper.md#aes1-adapter) is included in this tree. It
requires a firmware version whose `furi_hal_crypto_load_key` and
`furi_hal_crypto_unload_key` pair owns the AES1 mutex. The consumer's
`application.fam` selects it. The firmware NFC listener can stay in use;
consumers do not need to implement NFC to use AES1.

The [RP2350 adapters](rp2350.md) provide one-shot SHA-256 and a TRNG random
source. The hash adapter uses Pico SDK ownership; streaming hash stays in
software. The TRNG adapter needs exclusive peripheral access coordinated by
the consumer. There is no general-purpose AES accelerator on RP2350.

The [nRF52840 CryptoCell adapter](nrf52840.md) implements the AES and SHA-256/SHA-512
hooks and supplies a random source. It handles the installed SDK's RAM buffer
requirements. Other operations continue through software; the adapter does
not yet cover every overlapping CryptoCell engine. If a build does not include
the adapter, leave the hardware switches off. See [DRBG](drbg.md) for entropy
source ownership.

## Device check

Run known-answer vectors for each enabled operation on the actual device,
including unsupported widths and hardware failure paths. Measure end-to-end
latency in the consuming operation, including peripheral ownership, copies and
other application work. A host unit test or a successful link cannot establish
device timing or shared-peripheral behavior.
