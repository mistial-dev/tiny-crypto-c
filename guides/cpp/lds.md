<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A Logical Data Structure (LDS) Security Object lists the expected hashes
of numbered data groups. Use `lds::read` for the binary DER object.
Use `lds::read_content` when the input still includes the surrounding
OCTET STRING. The example parses the same object both ways.

Set `limits` for the maximum input, value size, element count and nesting
depth. Provide a stack of parser frames for that depth and initialize
`work` once for the sequence of operations.

```cpp
auto status = tiny_crypto::lds::read(der, limits, frames, work, object);
```

After `TC_TLV_OK`, `lds::find_hash` can locate a group's expected digest.
The view points into the encoded object. Keep those bytes unchanged
while using it. Authenticate the [signed content](/cpp/cms/) and validate
the signer before trusting the expected digest.

Pass the original group bytes to `lds::check_hash` in order. Check both
the return status and `matched`. The example completes the comparison
successfully but reports `matched == 0` because the test byte has the
wrong hash. With no work left, even looking up the digest returns
`TC_TLV_LIMIT`. In that case the comparison is incomplete.

See the [C++ reference](/cpp/#credential-readers-and-validation) for the surrounding API.
