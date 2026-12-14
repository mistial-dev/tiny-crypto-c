<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive a record key

Suppose two devices share a secret and need the same 32-byte record key.
The format tells you which derivation to use. A mismatch in the method,
the order of fields or the units of a length produces different keys.

- **Single-step derivation (SSKDF)** takes the shared secret and extra
  information specified by the protocol. Here SHA-256 hashes a four-byte
  counter starting at one, then the secret, then the ASCII bytes of `v1`.
- **Key-based derivation (KBKDF)** starts with a key already suitable for
  a message authentication code. Here we use [HMAC-SHA-256](/python/mac/)
  with the label `record` and the context `v1`.

## Encode the purpose and length

The KBKDF helper takes a **byte count** of 32. It writes the length in
**bits**, so the last four bytes encode 256. The 13 bytes of fixed input
are `72 65 63 6f 72 64` (record), `00` (separator), `76 31` (v1), and
`00 00 01 00` (length). Rebuild this input if you change the output size.

The three KBKDF modes differ in what goes before those bytes.

1. **Counter** puts the first counter value `00 00 00 01` at the front.
2. **Feedback** starts with a 32-byte initialization vector (IV). An
   additional block would use the previous output block in its place.
3. **Double pipeline** first computes an HMAC of the fixed input. It
   prefixes that result to the fixed input and computes a second HMAC.

The last two examples omit the optional counter. Both devices must agree
on its presence, width and position.

## Check four results

The test uses public bytes `00` through `1f` for both input roles so the
effect of each method is visible. It uses an all-zero test IV. Print
only these public test results. In an application use the secret, IV and
method your protocol specifies and erase key material after use.

Run `python record.py "$LIB"` with the [full Python build](/python/api/).
Each call replaces the bytes in the same output array.

```python
import sys
from tiny_crypto import Crypto, Digest, Mac

crypto = Crypto(sys.argv[1])
secret = bytes(range(32))
out = bytearray(32)
mac = Mac.HMAC_SHA256
try:
    crypto.sskdf_into(Digest.SHA256, secret, b"v1", out)
    print(out.hex())
    fixed = crypto.kbkdf_fixed_input(b"record", b"v1", len(out))
    crypto.kbkdf_counter_into(mac, secret, 32, b"", fixed, out)
    print(out.hex())
    crypto.kbkdf_feedback_into(mac, secret, bytes(32), fixed, out)
    print(out.hex())
    crypto.kbkdf_pipeline_into(mac, secret, fixed, out)
    print(out.hex())
finally:
    out[:] = bytes(len(out))
```

The lines are SSKDF, counter, feedback and double pipeline, in that order.

```text
b0f2f3c75f3d1ba73c52f0e598fac243269d1098c15e2a502ef8704dc8cd5e04
560680ec2f5add92882e40250841e2a03552e179ae2edc78bea1051f49a30396
5eebc7fa04241ea94d43decd6e154a827d5454ef494cd84875bd03bfce4f1db9
762399daaffb41147eec29497f97178f5fb77155e95490de6a4443fd7fc83c46
```

If the first line matches and all three KBKDF lines differ, compare the
13 fixed bytes first. Check for an extra string terminator or a length
encoded in bytes. If only feedback differs, compare the IV.

For password input see [PBKDF2](/python/pbkdf2/). For a protocol with
separate extraction and expansion stages see [HKDF](/python/hkdf/).

## Derive more than one block

A protocol asks for 65 bytes. Even SHA-512 produces only 64 per block.
With SHA-256 the library computes three blocks and takes the first byte
of the third. Pass one 65-byte destination. Two independent calls would
both start at counter one.

The test keeps the same public secret as above. SSKDF reads `v`, an
empty fragment and `1` in order on every block. This encodes `v1` without
a separator. KBKDF still uses label `record` and context `v1`, but its
length field now ends in `00 00 02 08` (520 bits).

Here every mode uses a 32-bit counter. Counter mode places it first.
Feedback and double pipeline place it between the iteration value and
the fixed input. For HMAC the initial feedback value is a zero-filled
buffer the size of one digest.

### Prepare the CMAC inputs

A participant who knows the key and can choose enough input bytes
could force a CMAC-derived block to a chosen value. The example follows
[NIST SP 800-108 Rev. 1, sections 4.1–4.3 and 6.7](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf).
To get `K(0)`, request one CMAC block in feedback mode with an empty IV
and no counter. Keep the 520-bit length field in the fixed input.

- **Counter** appends `K(0)` to the fixed input.
- **Feedback** starts with `K(0)` as the IV.
- **Double pipeline** uses the original fixed input and a counter.

The AES-256 example needs all three AES-CMAC derivation modes enabled
for 256-bit keys. Add these options to the full native build.

- `-DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256`
- `-DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256`
- `-DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256`

### Check the block boundaries

The three-key Triple DES example uses the first 24 key bytes and an
eight-byte CMAC block. Reserve Triple DES and SHA-1 for existing
protocols. The program prints only public test results.
Run this second file as `python blocks.py "$LIB"`.

```python
import sys
from tiny_crypto import CounterLocation, Crypto, Digest, Mac

crypto = Crypto(sys.argv[1])
secret = bytes(range(32))
out = bytearray(65)
fixed = crypto.kbkdf_fixed_input(b"record", b"v1", len(out))
hashes = [
    ("sha1", Digest.SHA1, Mac.HMAC_SHA1),
    ("sha224", Digest.SHA224, Mac.HMAC_SHA224),
    ("sha256", Digest.SHA256, Mac.HMAC_SHA256),
    ("sha384", Digest.SHA384, Mac.HMAC_SHA384),
    ("sha512", Digest.SHA512, Mac.HMAC_SHA512),
]


def derive_modes(name, mac, key, iv, counter_input):
    location = CounterLocation.AFTER_ITERATION
    crypto.kbkdf_counter_into(mac, key, 32, b"", counter_input, out)
    print(f"{name}-counter", out.hex())
    crypto.kbkdf_feedback_into(mac, key, iv, fixed, out, bits=32, location=location)
    print(f"{name}-feedback", out.hex())
    crypto.kbkdf_pipeline_into(mac, key, fixed, out, bits=32, location=location)
    print(f"{name}-pipeline", out.hex())


def derive_cmac(name, mac, key, block_size):
    first = bytearray(block_size)
    try:
        # One block with an empty IV and no counter gives CMAC(key, fixed).
        crypto.kbkdf_feedback_into(mac, key, b"", fixed, first)
        k0 = bytes(first)
        derive_modes(name, mac, key, k0, fixed + k0)
    finally:
        first[:] = bytes(block_size)


try:
    for label, digest, _ in hashes:
        crypto.sskdf_parts_into(digest, secret, [b"v", b"", b"1"], out)
        print(f"sskdf-{label}", out.hex())
    for label, digest, algorithm in hashes:
        zero_iv = bytes(crypto.sskdf_size(digest))
        derive_modes(f"hmac-{label}", algorithm, secret, zero_iv, fixed)
    derive_cmac("aes256", Mac.AES_CMAC, secret, 16)
    derive_cmac("tdea3", Mac.DES_CMAC, secret[:24], 8)
finally:
    out[:] = bytes(len(out))
```

Expect 26 lines, each with a label and 130 hex digits. If a SHA-256
result first differs at byte 33, check the second counter value
(`00 00 00 02`) and which bytes carry over from the first block.

`sskdf_parts_into` accepts up to `KDF_MAX_PARTS` (128) fragments.
Keep its destination separate from every input. The `finally` blocks
clear the mutable buffers. Python also creates immutable byte strings
for `K(0)` and the counter input. Those copies cannot be wiped in place.
