<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# GlobalPlatform Secure Channel

The C API in `<tiny_crypto/scp.h>` supports SCP01, SCP02, SCP03, and
SCP11. Select the protocol and implementation option provisioned on the
card. Use SCP01 or SCP02 for interoperability with existing TDEA cards.

## Build selection

Enable `TINY_CRYPTO_ENABLE_SCP` and select the protocol with
`TINY_CRYPTO_SCP_ENABLE_01`, `TINY_CRYPTO_SCP_ENABLE_02`,
`TINY_CRYPTO_SCP_ENABLE_03`, or `TINY_CRYPTO_SCP_ENABLE_11`. Each protocol
has separate host and card switches. SCP03 also has S8, S16, and AES
key-width selectors. SCP11 has variant, ECDH curve, and AES key-width
selectors. The AES and ECDH selections in the underlying library must
include the algorithms used by the channel. See the [installed build
example](ffi.md) for a working CMake configuration.

The safe Rust `scp03` and `scp11` Cargo features enable both roles and all
supported channel options for their respective protocols. The `scp11` feature
also enables GlobalPlatform and X.509 certificate integration.

Use an [application manifest](rust-reference.md#application-builds) for a
narrow build. For example, select the SCP11b host with P-256 and AES-128 in
`crypto.toml` and pass its absolute path in `TINY_CRYPTO_CONFIG`.

```toml
schema = 1
select = ["scp11-host", "scp11b", "scp11-p256", "scp11-aes128"]
```

Add `scp11-gp-certificates` or `scp11-x509-certificates` to the selection when
authorizing keys from certificate chains.

## Open and use a session

1. Provision the static keys and choose the local role and security
   parameters. The application supplies fresh challenges or ephemeral
   keys and sends the handshake APDUs over its transport.
1. An SCP11 host uses an authorized Security Domain public key. An
   SCP11a or SCP11c card uses an authorized off-card entity public key.
   Establish trust in these keys before processing the handshake. For
   SCP11c, the application enforces command grants, tracks transactions
   and replay state, and permits one active session per Security Domain.
1. Complete peer authentication and activate the session. The SCP11 card
   session starts provisionally and authenticates the first protected
   command before releasing its data.
1. For SCP03 and SCP11, finish processing the protected response before
   starting another exchange.
   Treat an ambiguous transport failure as a lost channel and establish a
   fresh session before further use.
1. Clear the session at teardown. Keep caller-owned session memory and
   borrowed policy context valid for the lifetime required by the API.

An explicit SCP01 or SCP02 host verifies the card cryptogram with
`TC_SCP01_session_authenticate_peer` or `TC_SCP02_session_authenticate_peer`.
The host builds EXTERNAL AUTHENTICATE with its protocol's
`host_external_command` function. The card passes the parsed command to
`card_external_accept`, which checks the cryptogram and the C-MAC before
activating the requested security level. The host calls
`host_external_finish` with the card status word and becomes active on
success. SCP02 implicit initiation uses the application AID.

SCP01 and SCP02 borrow a caller-owned `TC_SCP_TDEA_workspace`. A
host and card can share this workspace when their calls run sequentially.
Keep the workspace alive until both sessions are cleared. Give concurrent
sessions separate workspaces. Selecting SCP01 or SCP02 builds their private
TDEA operations even with `TINY_CRYPTO_ENABLE_DES=OFF`. Public DES modes
and MACs have separate build options.

For SCP03 and SCP11, use the C storage size and alignment queries for
the selected key width. In Rust, both protocols expose `storage_words` with the
shared `KeyWidth` enum. SCP11 handshake operations also take caller
scratch and an EC workspace. C++11 users can wrap active SCP03 and
SCP11 sessions in the noncopyable classes in `<tiny_crypto/scp.hpp>`.
The Rust APIs expose the handshake and protected exchange as separate
types. The Rust host can send protected commands through the
[APDU channel](apdu.md).

Safe Rust uses `apdu::Command` and `apdu::Response` across both SCP03
and SCP11. A host `exchange` borrows a reusable
`apdu::SecureExchangeScratch` and returns the active session with the
verified response. A Rust host command's requested length is the maximum
clear response data length. The protected APDU requests room for padding
and the response MAC, up to 256 wire data bytes. Verification enforces
the clear limit before returning the response. Allow two additional bytes
in the wire scratch for the status word. The output buffer must hold the
padded ciphertext length excluding the MAC. For example, a three-byte
encrypted response with an eight-byte MAC needs 26 bytes of wire scratch
and 16 bytes of output. Before a split Rust exchange, use the session
stage's `*_capacity` method to measure each command or response buffer while
retaining the current stage. The decryption capacity includes padding until
authentication completes. If the supplied buffer is short, a split message
operation returns `TransitionError::Buffer` with the unchanged stage and the
required capacity. Other failures clear the session.

Split command protection and response verification when the transport
owns the exchange. C callers can query the protected length with
`TC_SCP03_session_response_ne` or `TC_SCP11_session_response_ne` and
enforce the clear limit after verification.

SCP11 authentication groups temporary EC storage and its work budget in
`scp11::HandshakeWorkspace`.
Call the prepared host or card handshake's `scratch_bytes` method to size
its scratch buffer for the chosen identifiers.
For SCP11c with `KeyUsage::CommandEncryption`, use `protect_offline_command`
and `unprotect_offline_command` to keep processing a script without a secure
response between commands.

Between commands, either active Rust SCP03 role can apply or restore local
response protection with `begin_rmac` and `end_rmac`. The application
handles the corresponding peer exchanges. Calling `abort` consumes the
session and wipes its keys.

The safe Rust SCP11 card policy runs after native authentication and before
the verified command is returned. Denying a command or unwinding from the
policy clears the session and the plaintext written by decryption.

For SCP03, the C host passes the card's INITIALIZE UPDATE cryptogram to
`TC_SCP03_host_begin`. The card gets its cryptogram from
`TC_SCP03_card_begin`. Both use `TC_SCP03_configuration` for the
implementation byte and static keys. The calls finish using the challenge
bytes before returning. The host builds EXTERNAL AUTHENTICATE and checks
the response status. The card verifies the command and starts protected
messaging with `TC_SCP03_card_external_accept`.

In C, set the curve, key version and card identifiers in a reusable
`TC_SCP11_configuration`. Pass it with the per-exchange
`TC_SCP11_host_confirm_request` to `TC_SCP11_host_confirm`. The host
request carries the original command, the returned response and the
authorized card key. The card passes its credentials and incoming command
to `TC_SCP11_card_reply` in a `TC_SCP11_card_reply_request`. Keep the
configuration, requests, and their borrowed bytes separate from writable
keys, EC workspace, work budget, scratch, and response outputs.

The SCP11 X.509 Security Domain profile requires the subject's
`serialNumber` to contain the hex-encoded SDIN as a PrintableString.

The SCP11c card rejects PUT KEY, DELETE with a key selector, and SET STATUS.
Its required command policy applies the card's privileges, ownership, and
Delegated Management Token rules. Apply SCP11 v1.4 Annex B authorization
rules when the session is ANY_AUTHENTICATED and the Security Domain has
Authorized Management privilege, subject to the Annex B token conditions.
Table B-2 denies GET STATUS in that case. An AUTHENTICATED owner session
uses the usual command processing rules.

The installed host ABI exposes SCP03 and SCP11 to Python and .NET.
See [FFI build and smoke test instructions](ffi.md) for enabling the
native library. The Python sessions use context-managed storage and the
.NET sessions release native storage on disposal.

## Local SCP03 exchange

The [C example](../examples/scp03_exchange.c) authenticates both roles and
exchanges one encrypted command and response using fixed demonstration
keys. Build and run it with the native test profile.

```sh
cmake -S . -B build -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build --target test_scp03_exchange_example
ctest --test-dir build -R '^test_scp03_exchange_example$' --output-on-failure
```

## Verification

The [test instructions](testing.md) cover configuration and execution.
The native tests `test_scp`, `test_scp_tdea`, and `test_scp11` cover
published fixtures and local exchanges. The SCP02 implicit-mode transcript
uses OpenSSL-derived TDEA and Retail MAC results for consecutive commands,
the BEGIN R-MAC response, and END R-MAC. SCP11 includes published Samsung
transcripts, synthetic wide-curve and GP certificate fixtures, and a synthetic
SCP11b exchange cross-checked with OpenSSL ECDH and CMAC. The Rust tests
`scp_tdea`, `scp03`, and `scp11` cover safe session transitions and protected
APDU exchange.

## Arm resource probe

Run `bash tests/scp/arm_resources.sh` with Arm GNU Toolchain and CMake on
your path. It cross-links the SCP03 AES-128/S8 example for the RP2040
Cortex-M0+ and RP2350 Cortex-M33, reports linked text, data and BSS, and
prints the compiler's per-function stack usage. These frame sizes do not
include callees. The link omits board startup and does not run on hardware.

## AVR resource budget

CI checks flash, static RAM, and estimated project stack on the ATmega2560.
The probes cover host and card exchanges for SCP01, SCP02 with R-MAC,
SCP03 S8 with AES-128, and SCP11b with P-256 and AES-128. Run the check locally with
`python3 tools/measure_avr_resources.py --check tests/budgets/avr.json`.
