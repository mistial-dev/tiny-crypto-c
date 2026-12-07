<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# OSDP Secure Channel cryptography

A Control Panel (ACU) and Peripheral Device (PD) use a shared 16-byte Secure Channel
Base Key (SCBK). This library derives session keys, verifies the handshake proofs,
and protects payloads. The application handles the wire format, address and sequence
fields, link checks, peer limits, retransmission, and provisioning.

Enable `TINY_CRYPTO_ENABLE_OSDP_SC=ON` with AES, and include `<tiny_crypto/osdp_sc.h>`.
C++ uses `<tiny_crypto/osdp_sc.hpp>`. Safe Rust exposes the module through the
`osdp-sc` feature. The installed C ABI and full-profile .NET binding provide the
same detached operations. [Installed ABI and .NET](ffi.md#osdp-secure-channel)

The native implementation uses caller-owned storage and needs no heap or transport
callbacks. With runtime AES S-box tables, initialize them before the first session
with `TC_AES_init_sbox()` in C or C++ or `tiny_crypto_rust::initialize_aes_sbox()`
in Rust. Initialize them once during exclusive startup.

## Establish a session

1. Provision a unique SCBK for the device or select SCBK-D explicitly for installation.
   Provisioned mode rejects SCBK-D and all-zero keys. Inspect the established
   session's installation-key flag when enforcing commissioning policy.
1. Generate independent, unpredictable eight-byte random values. Start the ACU
   with its random value and send that value to the PD. The PD uses both random
   values to produce its 16-byte cryptogram. The application supplies and parses
   the surrounding handshake fields, including the key selector and PD UID.
1. Verify the PD cryptogram at the ACU and send the resulting ACU cryptogram.
   The PD verifies this proof and returns the initial response MAC. The ACU
   verifies that MAC before sending protected data.

## Protect and authenticate data

Before encoding the authenticated prefix, query the padded ciphertext length
with `TC_OSDP_SC_ciphertext_size` or Rust's `ciphertext_size`. Include that
length and the four-byte tag when encoding the OSDP length field. Pass the
exact application-encoded prefix and the plaintext to seal. Seal writes detached
ciphertext and the tag. A command or reply with no DATA field uses SCS_15 or
SCS_16. Supply empty plaintext and include every authenticated byte in the
prefix. The application selects and validates the security block type.

Validate the received frame and apply link policy before invoking open. Pass
the received prefix, ciphertext, and four-byte tag as separate inputs. Provide
a disjoint plaintext buffer with room for the ciphertext length, including padding.
Open authenticates before decrypting and publishes the actual plaintext length.
A short buffer preserves the session for retry. Authentication failure clears it.

Exchange one command and reply at a time per session. Store the serialized bytes
in the transport if retransmission is required. Sealing the same message again
would advance the cryptographic chain. Clear the session when the application
abandons the exchange, receives a terminal handshake rejection, or loses
synchronization. Start the next handshake with fresh random values.

The examples run both roles in one process and supply the prefixes as explicit
bytes. C++ and Rust session owners clear the keys on destruction. In C, call
`TC_OSDP_SC_clear` when finished. [C example](../examples/osdp_sc_exchange.c) ·
[Rust example](../bindings/rust/safe/examples/osdp-sc.rs)

```sh
cargo run --locked -p tiny-crypto-rust --features osdp-sc --example osdp-sc
```

## Embedded resources

CI checks flash, static RAM, estimated stack, and session size for the detached
exchange on ATmega2560. Reproduce the check with the pinned AVR toolchain.

```sh
python3 tools/measure_avr_resources.py --check tests/budgets/avr.json
```
