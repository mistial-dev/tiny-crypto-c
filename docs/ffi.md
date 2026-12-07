<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Calling tiny-crypto-c from .NET, Python, or Rust

ABI version 1 exposes one-shot SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 digests, and ECDSA
verification on P-192, P-256 and P-384. It also exposes SCP01, SCP02, SCP03 and SCP11
authentication and secure messaging, plus detached OSDP cryptography. Each operation
follows the native build's feature choices.
SHA digests are available through the ABI when their public one-shot forms are enabled.
Use the standalone header as the ABI reference. [C header](../ffi/tiny_crypto/ffi.h)

## Build and install

This host build enables SHA-256 and EC use with key generation compiled out.

```sh
cmake -S . -B build-ffi -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_SHA256=ON \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=OFF \
  -DTINY_CRYPTO_ENABLE_SCP=ON -DTINY_CRYPTO_SCP_ENABLE_01=OFF \
  -DTINY_CRYPTO_SCP_ENABLE_02=OFF -DTINY_CRYPTO_SCP_ENABLE_03=ON \
  -DTINY_CRYPTO_SCP_ENABLE_11=ON -DTINY_CRYPTO_ENABLE_TLV=ON \
  -DTINY_CRYPTO_AES_ENABLE_DYNAMIC=ON
cmake --build build-ffi --config Release
cmake --install build-ffi --config Release --prefix build-ffi/install
```

The install adds `tiny_crypto/ffi.h` and the native shared library. Look for
`libtiny-crypto-c-ffi.so` on Linux, `libtiny-crypto-c-ffi.dylib` on macOS, or
`tiny-crypto-c-ffi.dll` and its linker import library on Windows. Load a library built for the
process architecture. The host shared library is opt-in. Firmware builds use the native C API.

## Call the ABI

Check that `TC_FFI_abi_version` returns 1 before making other calls. Use the C calling
convention, signed 32-bit results, unsigned 32-bit identifiers, and native-width `size_t`
lengths. Lay out `TC_FFI_workspace` as a C struct and pass its size and the offset of
`capacity` to `TC_FFI_workspace_layout_matches`. A result of zero means the layouts differ.

Query `TC_FFI_digest_size` before allocating the digest buffer. A zero result means the
algorithm is unavailable. Pass input as bytes and a length. A null input pointer is valid
with zero length. The output may overlap the input, and errors leave the output unchanged.

ECDSA verification takes a precomputed digest, a SEC 1 uncompressed public key, and a
fixed-width signature made by concatenating the big-endian `r` and `s` values. Query
`TC_FFI_ecdsa_workspace_size` and `TC_FFI_ecdsa_workspace_alignment` for the selected curve.
If either returns zero, verification is unavailable. Allocate at least the requested size
at the requested alignment and keep the scratch buffer separate from the inputs and the
workspace descriptor. Keep all buffers valid until the call returns. The library clears
the scratch it uses after the arithmetic, and the caller frees its own storage.

Both operations return `TC_FFI_OK` on success. `TC_FFI_UNSUPPORTED` means the requested
algorithm is unavailable. `TC_FFI_LIMIT` means the output or workspace is too small.
`TC_FFI_ARGUMENT` means a buffer argument is invalid. ECDSA returns `TC_FFI_INVALID` for an
invalid signature or malformed key. `TC_FFI_ERROR` reports other native failures.

For SCP01 and SCP02, query `TC_FFI_scp_tdea_session_size` and
`TC_FFI_scp_tdea_session_alignment` for the selected protocol. Keep the zeroed
storage at its original address until `TC_FFI_scp_tdea_session_clear` wipes it.
Pass the static keys, role, and implementation in the configuration and the
per-exchange values in the challenges record. Check those record layouts with
`TC_FFI_scp_layout_matches` before the first call.

For SCP02 implementations that use a pseudorandom card challenge, derive it
before initializing the session with `TC_FFI_scp02_derive_card_challenge`.
Supply the command MAC key and the selected security domain's AID.

After initialization, the card writes its INITIALIZE UPDATE cryptogram.
The host verifies it before building EXTERNAL AUTHENTICATE. The card accepts
that command and the host finishes with the returned status word. The command
protection operations exchange a complete short APDU through its data field.
Supply and interpret Le through the transport. SCP02 also protects responses
and exposes the BEGIN and END R-MAC transitions. The card writes the current
MAC using `TC_FFI_scp02_card_end_rmac`. Pass the MAC and status word to
`TC_FFI_scp02_host_end_rmac`. It verifies the response before applying the
transition and wipes the session if verification fails.

For SCP03, query `TC_FFI_scp03_session_size` and
`TC_FFI_scp03_session_alignment` with the AES key length in bytes. A zero
result means that width is unavailable. Keep the aligned storage separate
from its descriptor, keys, and challenges. Call `TC_FFI_scp03_session_clear`
to wipe the storage before freeing it. Pass the reusable
`TC_FFI_scp03_configuration` and the exchanged challenges to
`TC_FFI_scp03_card_begin` to write the card cryptogram. After the transport
returns that cryptogram, call `TC_FFI_scp03_host_begin` to verify it and
prepare the host. The host builds EXTERNAL AUTHENTICATE with
`TC_FFI_scp03_host_external_command`, the card verifies it with
`TC_FFI_scp03_card_external_accept`, and the host confirms the returned
status word with `TC_FFI_scp03_host_external_finish`.

After SCP03 authentication succeeds, pass command headers and bodies to
the command protection functions. They update the class byte and output
length on success. Pass response data and the status word separately. Use
separate input and output buffers and process one response before the next
command.

Between exchanges, apply or restore local SCP03 response protection with
`TC_FFI_scp03_session_begin_rmac` and `TC_FFI_scp03_session_end_rmac`. The
application handles the corresponding commands with its peer. Use
`TC_FFI_scp03_session_abort` or `TC_FFI_scp11_session_abort` to wipe keys
and invalidate a session before cleanup.

For SCP11 session storage, query the size and alignment by AES key length.
Query the EC workspace size and alignment by the SCP11 key-agreement curve.
Use `TC_FFI_scp11_handshake_requirements` with the encoded command and handshake
configuration to get the selected AES key width, exact scratch size, and exact
card reply size before allocating storage.
A zero result means the requested width or curve is unavailable.
`TC_FFI_scp11_session_clear` wipes the entire aligned session buffer.

To start SCP11 on a host, select the curve and encode a
`TC_FFI_scp11_auth_command_request` with `TC_FFI_scp11_auth_command`. Pass a NULL
output descriptor first to measure the exact command length, then encode into
a buffer of that size.
Send the output unchanged. For host confirmation, pass the reusable
`TC_FFI_scp11_configuration` and a `TC_FFI_scp11_host_request` with those
command bytes, the received response body and status word, and the
authorized card key to `TC_FFI_scp11_host_confirm`. For a card, pass a
`TC_FFI_scp11_card_request` with the same configuration type to
`TC_FFI_scp11_card_reply`, then verify the first protected command before
dispatch. SCP11c cards require an authorization callback and a policy
descriptor that remains valid until session cleanup. Use
`TC_FFI_scp_layout_matches` to check each secure-channel record's size and field
offsets. Keep descriptors and their borrowed inputs disjoint from writable
storage.

For SCP11 commands and responses, follow the same buffer and APDU conventions
as for SCP03. The SCP11 functions take the corresponding SCP11 session buffer.
Query `TC_FFI_scp03_message_capacity` or `TC_FFI_scp11_message_capacity` to
measure the output buffer for the current session state. Decryption capacity
includes padding, which authentication removes before returning the clear length.
Python measures before allocating each message buffer. .NET exposes this query
as `MessageCapacity` on both session types.

## Python SCP03

Add `bindings/python` to `PYTHONPATH` and import `Scp03` and
`Configuration` from `tiny_crypto_scp03`. Load the installed shared library
with `Scp03` and create a `Configuration` with the implementation option
and provisioned keys. On the card, `begin_card` takes the configuration
and challenges and returns the session and cryptogram. On the host,
`begin_host` also takes the received card cryptogram. Use each session in
a `with` block to wipe its native storage on exit.

The application exchanges challenges and sends and receives APDUs. Pass the
APDU header and body as a `Command`. Pass response data and the two-byte status
word separately. SCP03 sessions expose `begin_rmac` and `end_rmac` between
exchanges. Both protocols expose `abort` to invalidate an open session.
See the host and card exchange in the [Python smoke client](../tests/ffi/smoke.py).

## Python SCP11

Add `bindings/python` to `PYTHONPATH` and load the installed library with
`tiny_crypto_scp11.Scp11`. On the host, call `prepare_host`, send its
`command_data`, and pass the response body and status to `confirm` with the
authorized card key. On the card, `card_reply` returns the reply body and
the provisional session. Send the reply with status `9000` and verify the
first protected command before dispatch.

Both roles use context-managed sessions and the same command and response
methods as Python SCP03. The card retains its authorization callback until
cleanup. See the end-to-end exchange in the [Python smoke client](../tests/ffi/smoke.py).

## .NET

The .NET 8 binding supports the full native profile. Download the .NET artifact for your
OS and process architecture from the CI run. It contains `TinyCrypto.dll`, IntelliSense
documentation in `TinyCrypto.xml`, and the matching native shared library.

Add a reference to `TinyCrypto.dll` and keep its XML file beside it. Copy the native
library alongside your application's output so the .NET loader can find it. The public
types are in the `OpenPhysical.TinyCrypto` namespace.

To build and test the same artifact locally, install the .NET 8 SDK, Python 3 and Rust,
then run:

```sh
cmake -S . -B build-ffi-full -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_TARGET=full \
  -DTINY_CRYPTO_AES_SBOX_MODE=constant-time
cmake --build build-ffi-full --config Release
cmake --install build-ffi-full --config Release --prefix build-ffi-full/install
python3 tests/ffi/smoke.py --prefix build-ffi-full/install --mode enabled \
  --dotnet-output build-ffi-full/dotnet
```

### Digests and ECDSA verification

Use `Digest.GetSize` to size the destination and `Digest.Compute` to hash bytes into it.
`Ecdsa.VerifyDigest` takes a precomputed digest, an uncompressed SEC 1 key, and a
fixed-width signature containing `r` followed by `s`. It returns `false` when the
signature fails verification and manages its own native scratch storage.

### SCP01 and SCP02

Create a `ScpTdeaConfiguration` and `ScpTdeaChallenges` for the implementation
option your Security Domain uses. For SCP01 or explicit SCP02, call
`ScpTdeaSession.BeginHost` with the returned card cryptogram. The host builds
EXTERNAL AUTHENTICATE, passes its header and data to the transport, and finishes
with the returned status word. On the card, `BeginCard` writes the INITIALIZE
UPDATE cryptogram, and `AcceptExternalAuthenticate` verifies the command before
opening secure messaging. Implicit SCP02 uses `BeginImplicitHost` or
`BeginImplicitCard` with a sequence counter and AID.

For an SCP02 implementation that uses a pseudorandom challenge, call
`DeriveScp02CardChallenge` before `BeginCard`.

Pass short command APDUs through `ProtectCommand` and `UnprotectCommand`, with
Le handled by the transport. A 260-byte destination can hold any supported
protected command. When receiving, an output buffer as large as the received
APDU has room for the decoded data. SCP02 also exposes response protection and
BEGIN and END R-MAC transitions. For END R-MAC, call `EndResponseMac` on the card
and pass its MAC and status word to `FinishResponseMac` on the host. Allow up to
ten extra response bytes for the status word and optional MAC. Use `using` to
wipe session state when the exchange ends. [Managed exchange tests](../tests/ffi/dotnet/ScpTdeaSmoke.cs)

### SCP03

The public API uses spans. Dispose the session with `using` to wipe its native storage.
Pass a `Scp03Configuration` and the two challenges to `BeginCard` to start
the card and write its cryptogram to the output span. Pass the configuration,
challenges, and received cryptogram to `BeginHost` on the host. The begin
methods borrow the configuration keys for the duration of the call.

Pass disjoint input and output buffers to the messaging methods. They return
the number of bytes written. Process the response after each command and pass
its status word separately. SCP03 sessions expose `BeginRmac` and
`EndRmac` between exchanges. Both protocols expose `Abort` to invalidate
an open session. See the host and card exchange in the
[.NET smoke client](../tests/ffi/dotnet/Program.cs).

### SCP11

On the host, call `PrepareHost` with the selected
curve and send its `CommandData`. Call
`Confirm` with the response and authorized card key to open a session.
On the card, `CardReply` writes the authentication response body and returns
the provisional session. Send the reply with status `9000`.

Use `using` to wipe every session on disposal. SCP11c card sessions require
an authorization delegate, which stays rooted until cleanup. The delegate
receives the authenticated header and data before dispatch.

### OSDP Secure Channel

Use `OsdpSecureChannel` to create a controller or peripheral session. Supply an explicit
installation or provisioned key source and fresh eight-byte random values. The handshake
methods take and return cryptograms and the initial response MAC. The application sends
and validates the OSDP fields.

Call `CiphertextSize` before encoding the bytes the MAC covers. Pass those bytes to
`Seal` as the prefix and send the returned ciphertext and four-byte tag. On receipt,
pass the same prefix, ciphertext, and tag to `Open`. It authenticates the message before
returning plaintext. The [managed smoke client](../tests/ffi/dotnet/OsdpSmoke.cs)
exercises the handshake, short-buffer retry, and authentication failure using safe C#.

## Interop examples

The smoke clients check version and layout, hash a known message, verify a P-256 signature,
and check rejected calls. Run the Python and Rust clients against either ABI configuration.
The .NET build above also runs the managed client against the full native profile.

```sh
python3 tests/ffi/smoke.py --prefix build-ffi/install --mode enabled
```

Repeat the smoke test with digest, ECDSA verification, SCP03, and SCP11 disabled. This build
keeps EC key generation enabled and checks that the installed ABI reports the
disabled operations as unavailable.

```sh
cmake -S . -B build-ffi-disabled -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_AES=OFF -DTINY_CRYPTO_ENABLE_SHA256=OFF \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=ON -DTINY_CRYPTO_EC_ENABLE_USE=OFF
cmake --build build-ffi-disabled --config Release
cmake --install build-ffi-disabled --config Release --prefix build-ffi-disabled/install
python3 tests/ffi/smoke.py --prefix build-ffi-disabled/install --mode disabled
```

[Python ctypes](../tests/ffi/smoke.py) · [.NET LibraryImport](../tests/ffi/dotnet/Program.cs) ·
[Rust extern C](../tests/ffi/smoke.rs)
