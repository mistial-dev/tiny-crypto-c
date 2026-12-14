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
  a message authentication code. Here we use [HMAC-SHA-256](/cpp/mac/)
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

Enable SSKDF-SHA256, the KBKDF fixed input helper and all three
HMAC-SHA-256 modes in the [native build](/cpp/examples/). Save this
as `record.cpp` and set `prefix` to the installation directory.

```sh
c++ -std=c++11 -I"$prefix/include" record.cpp "$prefix/lib/libtiny-crypto-c.a" -o record
./record
```

```cpp
#include <tiny_crypto/kdf.hpp>
#include <tiny_crypto/sskdf.hpp>
#include <stdio.h>

namespace tc = tiny_crypto;
static void show(tc::buffer output)
{
    for (size_t i = 0; i < output.capacity; ++i)
        printf("%02x", (unsigned)output.data[i]);
    putchar('\n');
}

int main(void)
{
    uint8_t key[32], iv[32] = {0}, result[32];
    const uint8_t label[] = "record", context[] = "v1";
    uint8_t encoded[TC_KBKDF_FIXED_INPUT_LEN(sizeof label - 1, sizeof context - 1)];
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = (uint8_t)i;
    const tc::bytes secret = {key, sizeof key}, info = {context, sizeof context - 1};
    const tc::bytes purpose = {label, sizeof label - 1}, initial = {iv, sizeof iv};
    const tc::bytes empty = {nullptr, 0}, fixed = {encoded, sizeof encoded};
    const tc::buffer storage = {encoded, sizeof encoded}, out = {result, sizeof result};
    const tc::kbkdf_params params = {TC_KBKDF_COUNTER_32, 0, 0};

    int ok = tc::sskdf_sha256(secret, &info, 1, out) == TC_OK;
    if (ok) {
        show(out);
        ok = tc::kbkdf_fixed_input(purpose, info, sizeof result, storage) == TC_OK;
    }
    if (ok) {
        ok = tc::kbkdf_hmac_sha256_counter(secret, params, empty, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    if (ok) {
        ok = tc::kbkdf_hmac_sha256_feedback(secret, params, initial, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    if (ok) {
        ok = tc::kbkdf_hmac_sha256_pipeline(secret, params, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    tc::secure_zero(out);
    TC_secure_zero(key, sizeof key);
    return ok ? 0 : 1;
}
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

For password input see [PBKDF2](/cpp/pbkdf2/). For a protocol with
separate extraction and expansion stages see [HKDF](/cpp/hkdf/).
