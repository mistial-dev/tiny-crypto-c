<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

HKDF derives key bytes from a shared secret. The extraction step uses
`salt` and `secret` to form an intermediate key. Expansion uses `info`
to identify the purpose of the output. Both peers must encode all three
inputs identically. For example, a protocol can assign separate labels
to requests and replies.

Pass the three inputs as `tiny_crypto::bytes` views. Set the length of
the writable `output` span to the exact number of bytes the protocol
requires.

```cpp
auto status = tiny_crypto::hkdf_sha256_derive(salt, secret, info, output);
```

Read the derived key only after `TC_OK` and wipe it after use. The
example requests 72 bytes, so SHA-256 expansion produces two complete
32-byte blocks and eight bytes from a third. A zero-byte request fails
with `TC_ERROR`.

Use `hkdf_sha256_extract` and `hkdf_sha256_expand` separately when you
need several outputs from the same intermediate key. The test checks
that the split calls and `hkdf_sha256_derive` agree on all 72 bytes.
Its final case passes the secret as two consecutive spans, which
preserves their order without allocating a combined buffer.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
