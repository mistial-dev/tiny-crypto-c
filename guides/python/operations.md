<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Choose a Python operation

Use `tiny_crypto.Crypto` for computations
on bytes and the protocol clients for stateful exchanges with a card or
peripheral. The `tiny-crypto-python` distribution also provides native
constants in `tiny_crypto_constants.Native`. For example, use
`Native.APDU_SHORT_COMMAND_MAX_BYTES` to reserve a reusable short-command
buffer. Pass the typed selectors in `tiny_crypto` to protocol methods.

- [Hash a stream](#hash-a-stream) or [authenticate a message](#authenticate-a-message).
- [Derive a key](#derive-a-key) or [wrap it for storage](/python/aes-kw/).
- [Protect a packet](#protect-a-packet) or [process a raw cipher stream](#process-a-raw-cipher-stream).
- [Verify a signature](#verify-a-signature) or [read an encoded object](#read-an-encoded-object).
- [Check a credential](#check-a-credential) or [open a secure channel](#open-a-secure-channel).

## Run the examples

Follow the [full build instructions](/python/api/). Save this setup and
the example blocks you want in `operations.py`, then run
`python operations.py "$LIB"`. Each block uses the setup below. A failed
check raises an exception. Successful checks finish silently. Use the
fixed keys only for testing.

```python
import hashlib
import hmac
import secrets
import sys
import tiny_crypto as tc

crypto = tc.Crypto(sys.argv[1])
message = b"sample"
```

Pass immutable `bytes` for input unless the operation explicitly accepts
a mutable buffer. Reserve a separate `bytearray` for methods ending in
`_into`. Keep it exclusive until the call returns. `TypeError` indicates
a wrong Python type, `ValueError` an invalid value or rejected encoding,
`OverflowError` an exceeded limit, and `NotImplementedError` a missing
native operation. Use `with` for native streams so `close` runs on errors.

## Hash a stream

For a single SHA digest, `digest` returns bytes and `digest_size` reports
the result length. A file reader can use [`hash`](/python/examples/) to
process chunks. `hash_size` and `hash_workspace_size` report the stream's
digest and native workspace sizes. Check each separately when targeting a
small build. Use [MD5](/python/md5/) only for legacy checksums.

For BLAKE2, choose `blake2b` or `blake2s` at construction. The output size
is part of the algorithm input. A 32-byte BLAKE2b digest differs from the
first 32 bytes of the default 64-byte digest.

```python
if not crypto.blake2_workspace_size(tc.Blake2Algorithm.BLAKE2B):
    raise NotImplementedError("BLAKE2b unavailable")
with crypto.blake2b(digest_size=32) as stream:
    stream.update(message[:2])
    stream.update(message[2:])
    result = stream.digest()
if result != hashlib.blake2b(message, digest_size=32).digest():
    raise RuntimeError("BLAKE2b mismatch")
```

`Hash` and `Blake2Hash` expose `name` and `digest_size`. After the last
`update`, finalize once with `digest`, `hexdigest` or `digest_into`.
A second finalization raises `RuntimeError`.

## Authenticate a message

A message authentication code (MAC) lets a receiver check that someone
with the shared key authenticated the exact message bytes.
For HMAC and CMAC, `mac_generate_size` and `mac_verify_size` report the
available full tag lengths for each direction. `mac` generates a tag.
Check the length your protocol requires before calling `verify_mac`.
A false result rejects the message.

```python
algorithm = tc.Mac.HMAC_SHA256
key = secrets.token_bytes(32)
tag = crypto.mac(algorithm, key, message, 32)
if len(tag) != 32 or not crypto.verify_mac(algorithm, key, message, tag):
    raise ValueError("HMAC rejected")
if crypto.verify_mac(algorithm, key, message + b"!", tag):
    raise RuntimeError("Modified message accepted")

with crypto.mac_stream(algorithm, key) as stream:
    stream.update(message)
    if not hmac.compare_digest(stream.digest(), tag):
        raise RuntimeError("Streaming MAC mismatch")
```

For chunked input, `mac_stream_size` gives the result length and
`mac_stream_workspace_size` the storage requirement. A `MacStream` uses
the same finalization methods as a hash. Reserve `set_iv` for a mode and
protocol that specify an initial chaining value.

### Bind a tag to its purpose

`kmac256` takes an explicit tag length and optional customization bytes.
Use the same customization and required tag length at both ends. For
incremental input, pass the length when finishing `kmac256_stream`.

```python
key = secrets.token_bytes(32)
label = b"example record v1"
with crypto.kmac256_stream(key, custom=label) as stream:
    stream.update(message)
    tag = stream.digest(32)
if len(tag) != 32 or not crypto.verify_kmac256(key, message, tag, custom=label):
    raise ValueError("KMAC256 rejected")
```

Use `kmac256_available` and `kmac256_workspace_size` to check a build.
For an existing ISO 9797-1 system, `iso9797_available` also takes the
algorithm, padding and key length. Pair `iso9797` with `verify_iso9797`
or feed chunks to `iso9797_stream`. `iso9797_workspace_size` reports its
storage requirement. The following retail MAC test uses the two-key
algorithm and a message that already fills whole blocks.

```python
key = bytes.fromhex("0123456789abcdeffedcba9876543210")
args = (tc.Iso9797Algorithm.ALG3, tc.Iso9797Padding.NONE, key)
data = b"Now is the time for all "
tag = crypto.iso9797(*args, data)
if tag.hex() != "a1c72e74ea3fa9b6" or not crypto.verify_iso9797(*args, data, tag):
    raise RuntimeError("Retail MAC test failed")
```

## Derive a key

Start with the type of input material. A password, a shared secret and an
existing derivation key serve different purposes.

### Password with a work limit

`pbkdf2_size` gives the digest width. To produce multiple blocks, budget
one HMAC call per iteration per output block. Here 33 output bytes require
two SHA-256 blocks. Three iterations make the work limit easy to check in
this test. Apply the password policy of your system to real inputs.

```python
algorithm = tc.Digest.SHA256
password, salt = b"test password", bytes(range(16))
iterations = 3
result = bytearray(33)
width = crypto.pbkdf2_size(algorithm)
if not width:
    raise NotImplementedError("PBKDF2-SHA256 unavailable")
blocks = (len(result) + width - 1) // width
try:
    crypto.pbkdf2_into(algorithm, password, salt, iterations, iterations * blocks, result)
    reference = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, len(result))
    if not hmac.compare_digest(result, reference):
        raise RuntimeError("PBKDF2 mismatch")
finally:
    result[:] = bytes(len(result))
```

An insufficient HMAC budget raises `OverflowError`. Enforce an independent
upper bound on accepted work before using parameters from a file.

### Shared secret

[HKDF](/python/hkdf/) combines extraction and expansion in `hkdf_derive`.
Use `hkdf_extract` and `hkdf_expand` for multiple labeled outputs.
`hkdf_size` probes each operation. For a protocol specifying single-step
derivation, `sskdf_size` reports the digest width and `sskdf_into` fills the
destination. This example checks the first counter block independently.

```python
secret = bytes(range(32))
info = b"example key"
result = bytearray(32)
crypto.sskdf_into(tc.Digest.SHA256, secret, info, result)
if result != hashlib.sha256((1).to_bytes(4, "big") + secret + info).digest():
    raise RuntimeError("Single-step KDF mismatch")
```

### Existing derivation key

`kbkdf_available` checks a MAC and derivation mode. For counter mode,
`kbkdf_fixed_input` encodes the label, separator, context and requested
output bit length. Pass the desired byte count to the helper. The third
argument of `kbkdf_counter_into` is the counter width in bits.

```python
key = bytes(range(32))
output = bytearray(32)
fixed = crypto.kbkdf_fixed_input(b"example", b"context", len(output))
crypto.kbkdf_counter_into(tc.Mac.HMAC_SHA256, key, 32, b"", fixed, output)
expected = hmac.digest(key, (1).to_bytes(4, "big") + fixed, "sha256")
if not hmac.compare_digest(output, expected):
    raise RuntimeError("Counter KDF mismatch")
```

For feedback mode, supply the protocol IV to `kbkdf_feedback_into`.
For double-pipeline mode, use `kbkdf_pipeline_into`. Both accept optional
counter width and position. Follow the protocol's encoding of the fixed input.

### Card keys and storage

Use [AN10922](/python/an10922/) for a card-specific key. `an10922_size`
selects the output capacity and `an10922_diversify_into` fills that prefix.
For [AES key wrap](/python/aes-kw/), `wrap_key` returns protected bytes and
`unwrap_key` returns the verified original key or raises `ValueError`.

## Protect a packet

Associated data, such as a record header, stays readable. Changing it
invalidates the authentication tag even when the ciphertext is intact.
Use `seal` to produce ciphertext and an authentication tag for AES-GCM,
CCM, EAX or EAX-prime. Check `can_seal` and `can_open` with the mode and
key length if your build selects individual operations. The receiver must
supply the same associated data and nonce and enforce the required tag
length before calling `open`.

```python
key = secrets.token_bytes(16)
nonce = secrets.token_bytes(12)
header = b"record v1"
ciphertext, tag = crypto.seal(tc.Aead.GCM, key, nonce, header, message)
if len(tag) != 16:
    raise ValueError("Unexpected GCM tag length")
if crypto.open(tc.Aead.GCM, key, nonce, header, ciphertext, tag) != message:
    raise RuntimeError("GCM round trip failed")
try:
    crypto.open(tc.Aead.GCM, key, nonce, b"changed", ciphertext, tag)
except ValueError:
    pass
else:
    raise RuntimeError("Changed header accepted")
```

A rejected packet raises `ValueError`. Consume plaintext only after
`open` succeeds. Ensure nonce uniqueness under each key. The example
generates a new key for a single packet.

### Stream GCM ciphertext

Check `gcm_workspace_size` for the key width. Feed all header bytes to
`update_aad` before the first payload. Save the tag returned by `finish`,
or use `finish_into` with a writable destination. The receiver needs the
complete packet to authenticate it.

```python
key = secrets.token_bytes(16)
nonce = secrets.token_bytes(12)
with crypto.gcm_sealer(key, nonce) as stream:
    stream.update_aad(b"header")
    ciphertext = stream.update(message[:2]) + stream.update(message[2:])
    tag = stream.finish()
if crypto.open(tc.Aead.GCM, key, nonce, b"header", ciphertext, tag) != message:
    raise RuntimeError("Streamed GCM failed")
```

### Keep associated data components separate

AES-SIV takes a combined key and an ordered sequence of associated data.
Probe `siv_can_seal` and `siv_can_open` with the combined key length.
Keep every boundary when passing components to `siv_open`. Joining two
fields changes the authenticated input.

```python
key = secrets.token_bytes(32)
parts = [b"account", b"record", secrets.token_bytes(16)]
ciphertext, tag = crypto.siv_seal(key, parts, message)
if crypto.siv_open(key, parts, ciphertext, tag) != message:
    raise RuntimeError("SIV round trip failed")
```

## Process a raw cipher stream

Use a raw cipher for protocols that already define how to authenticate
the message. `cipher_workspace_size` takes the mode, direction and key
length. `cipher` returns an AES or DES-family context. Use `update` for a
new result or `update_in_place` for a writable `bytearray`. Follow the
mode's block and IV requirements. `set_iv` installs a new IV in supported
modes. This AES-CBC example supplies one complete block.

```python
key = secrets.token_bytes(16)
iv = secrets.token_bytes(16)
block = bytes(range(16))
with crypto.cipher(tc.CipherMode.AES_CBC, tc.CipherDirection.ENCRYPT, key, iv=iv) as enc:
    encrypted = enc.update(block)
with crypto.cipher(tc.CipherMode.AES_CBC, tc.CipherDirection.DECRYPT, key, iv=iv) as dec:
    if dec.update(encrypted) != block:
        raise RuntimeError("CBC block mismatch")
```

`stream_cipher_workspace_size` probes ChaCha20 or Salsa20/20.
`stream_cipher` accepts a 32-byte key, nonce and initial block counter.
ChaCha20 uses a 12-byte nonce and 32-bit counter. Salsa20/20 uses an
8-byte nonce and 64-bit counter. Reserve a unique keystream per message.
The following inputs come from the RFC 8439 section 2.3.2 block test.

```python
key = bytes(range(32))
nonce = bytes.fromhex("000000090000004a00000000")
with crypto.stream_cipher(tc.StreamCipherAlgorithm.CHACHA20, key, nonce, 1) as stream:
    data = bytearray(16)
    stream.update_in_place(data)
if data.hex() != "10f1e7e4d13b5915500fdd1fa32071c4":
    raise RuntimeError("ChaCha20 block prefix mismatch")
```

## Verify a signature

[`verify_ecdsa`](/python/ec/) takes an uncompressed public point, a digest
and a fixed-width signature. For [RSA](/python/rsa/), `verify_rsa_v15` and
`verify_rsa_pss` take unsigned key components and a precomputed digest.
Set the PSS mask hash and salt length from the protocol. Reject a false
verification result. Establish the signer's identity separately.

### Work with complete curve points

`ec_point_size` returns the encoded point length. `ec_point_work` gives the
budget for one addition or multiplication. `ec_point_add` and
`ec_point_multiply` return bytes. Use `ec_point_add_into` or
`ec_point_multiply_into` with a disjoint mutable output to reuse storage.

The following check doubles the P-256 generator using both operations.
A shared `WorkBudget` bounds their combined cost. Read `budget.remaining`
after each call to track the remaining work. Insufficient work raises
`OverflowError`. An invalid point or overlapping output raises `ValueError`.

```python
curve = tc.Curve.P256
generator = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
cost = crypto.ec_point_work(curve, tc.EcPointOperation.ADD)
cost += crypto.ec_point_work(curve, tc.EcPointOperation.MULTIPLY)
budget = tc.WorkBudget(cost)
output = bytearray(crypto.ec_point_size(curve))
crypto.ec_point_multiply_into(curve, (2).to_bytes(32, "big"), generator, output, work=budget)
if crypto.ec_point_add(curve, generator, generator, work=budget) != output:
    raise RuntimeError("Point doubling mismatch")
```

## Decode compressed records

Use [`gzip_decode_into`](/python/gzip/) with complete GZIP members,
a separate `bytearray` and a `GzipBudget`. Read only the returned byte
count. `OverflowError` means the work allowance or output capacity ran out.
Check `work.remaining` before processing the next record.

## Read an encoded object

### Build a TLV or read DER

For a [tag, length and value](/python/tlv/), `tlv_encode` returns bytes.
Use `tlv_encoded_size` before writing to caller storage with
`tlv_encode_into`. Pass the tag in encoded form.

The [DER guide](/python/der/) shows how to preserve exact bytes. Choose
the reader based on which layer of the encoding you have.

| Task                             | Reader and result                                                                                                                                   |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Preserve sign or get a magnitude | `der_integer` returns signed contents and a sign flag. `der_positive_integer` strips the sign octet. `der_integer_contents` accepts contents alone. |
| Read an unsigned value           | `der_uint32` accepts a complete INTEGER. `der_uint32_contents` accepts its contents.                                                                |
| Inspect a primitive              | `der_bit_string` returns bits and the unused count. `der_boolean` returns a Boolean. `der_null` checks NULL encoding.                               |
| Match an identifier              | `der_oid` and `der_oid_contents` expose OID value bytes. `der_algorithm_identifier` also returns optional encoded parameters.                       |
| Inspect a container              | `der_sequence` and `der_set` expose contents. Validate the members and any required ordering.                                                       |
| Decode a key                     | `der_subject_public_key` and `der_private_key_info` return structured fields. For RSA components use `der_rsa_public` or `der_rsa_private`.         |
| Convert a signature              | `der_ecdsa_signature` returns positive integer magnitudes. Pad both to the curve width before verification.                                         |

### Inspect signed content

Start with `cms_signed_data` and explicit `ParseLimits`. Read a single
`cms_signer_info` or bound the signer count with `cms_signers`. Keep the
original bytes behind borrowed views. Use `cms_digest_algorithms_check`
to check the signer's digest against the declared set.

`cms_signed_attributes` takes explicit encoding, OID and attribute policies.
`cms_content_digest` hashes the encapsulated OCTET STRING's value.
`cms_content_digest_check` compares the expected type and complete digest.
For detached content, preserve the original order of the signed parts.

Run [`validate_cms`](/python/cms/) with the expected content type, trust
material and evaluation time to check the signature and signer path.
See [detached validation](/python/validation/) for a changed-content test.

### Check passport data groups

[`lds_read`](/python/lds/) reports the digest and covered groups.
`lds_hash` retrieves a group's expected digest. Require `lds_hash_check`
to return `True`. A mismatch returns `False` and a missing group returns
`None`. Authenticate the enclosing security object separately.

## Check a credential

For a single issuer key, [`x509_verify_signature`](/python/x509-crypto/)
checks the signature on one DER certificate. To decide whether to trust
a credential, follow these steps.

1. Supply the application's [trust anchors](/python/x509-trust-anchors/),
   issuer candidates and [CRLs](/python/x509-crl/). Choose the evaluation
   time explicitly. [`validate_certificate`](/python/x509-path/) checks a
   certificate path and reports the selected anchor and revocation coverage.
1. For slots 9A and 9E, use [`validate_card_certificate`](/python/piv-card-check/)
   with the card profile and key role. Provide [OCSP evidence](/python/x509-ocsp/)
   if required. A `ValidationError` carries a native rejection status.
1. [`chuid`](/python/piv-card/) returns borrowed fields. `piv_security` reads the
   security object and `piv_security_group` locates a container's group.
   Validate the signatures before using those fields for a decision.
1. [`fascn_read` and `fascn_write`](/python/fascn/) convert numeric fields
   to and from the 25-byte identifier. For [TWIC](/python/twic/) use
   `twic_uuid_read`, `twic_uuid_write` and `twic_uuid_match` to compare
   credential identifiers.

Read a [TWIC privacy key](/python/twic/#read-a-twic-privacy-key) into a
separate 16-byte buffer with `twic_tpk_read_into`. Pass the exact ciphertext
to `twic_object_decrypt_in_place` and use the returned plaintext length.
`twic_object_encrypt_in_place` returns the padded length. Authenticate
decrypted records separately and wipe both mutable buffers after use.

Check `twic_ccl_is_fresh` before `twic_ccl_contains`. The cancellation list
and certificate revocation answer different questions. For barcode data,
`aamva_find_subfile` and `aamva_find_field` return borrowed views or `None`.
Neither a barcode nor a matching identifier proves live key possession.

## Frame a card command

Use [APDU framing](/python/apdu/) to encode an `ApduCommand` with
`apdu_command_encode` or to reuse a transmit buffer with `apdu_command_size`
and `apdu_command_encode_into`. `apdu_response_read` borrows the reply data.
Inspect `apdu_status_classify` before using that data.

## Open a secure channel

Select a protocol from the card or device configuration. These clients
manage cryptographic state. Your application transports commands and
responses. Use one ordered exchange per session and close the session
after a failed authentication or a lost response.

### GlobalPlatform smart cards

- [SCP03](/python/scp/) uses `tiny_crypto_scp03.Scp03`. `begin_host` checks
  the card cryptogram from `begin_card`. Send `external_authenticate` to the
  card's `accept_external_authentication`, then call
  `finish_external_authentication` with the actual status word. Use
  `begin_rmac` and `end_rmac` for a negotiated response protection interval.
- [SCP01 and SCP02](/python/#scp01-and-scp02) use
  `tiny_crypto_scp_tdea.ScpTdea`. Check `supports` for the selected protocol.
  `derive_card_challenge` produces a six-byte SCP02 challenge. Explicit sessions
  start with `begin_host` or `begin_card`. The implicit SCP02 forms use
  `begin_implicit_host` and `begin_implicit_card`. The host's `finish_rmac`
  verifies the card's END R-MAC response before ending protection.
- [SCP11](/python/#scp11) uses `tiny_crypto_scp11.Scp11`. Call `prepare_host`
  and send the returned handshake’s `command_data`. Verify the card’s
  `card_reply` with `confirm`. A standalone `transcript` exposes `shared_info`, `receipt`
  and `verify_receipt`. `encode_response` and `parse_response` work with
  response bodies. `x963_sha256_into` fills a caller-owned derivation buffer.

For protected messaging, pair `protect_command` with `unprotect_command`
and `protect_response` with `unprotect_response`. SCP03 and SCP11 sessions
can `abort` an exchange. Context managers release the native workspace.

### OSDP peripherals

[`tiny_crypto_osdp.Osdp`](/python/osdp-sc/) exposes `start_controller` and
`start_peripheral`. The controller calls `verify_peripheral` with the
peripheral proof. Both roles call `complete` in handshake order.
Check `uses_installation_key` to distinguish provisioning from normal use.
Calculate `ciphertext_size` before forming the frame prefix. Use `seal`
and `open` on the session for protected frames.

For [CRC checksums](/python/crc/), pass the previous register to
`crc16_update` or `crc32_update` and apply the protocol's final transform
once. A checksum detects transmission errors independently of secure
channel authentication.
