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
  a message authentication code. Here we use [HMAC-SHA-256](/c/mac/)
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
HMAC-SHA-256 modes in the [native build](/c/examples/). Save this
as `record.c` and set `prefix` to the installation directory.

```sh
cc -std=c99 -I"$prefix/include" record.c "$prefix/lib/libtiny-crypto-c.a" -o record
./record
```

```c
#include <tiny_crypto/kdf.h>
#include <tiny_crypto/sskdf.h>
#include <stdio.h>

static void show(TC_buffer output)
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
    const TC_bytes secret = {key, sizeof key}, info = {context, sizeof context - 1};
    const TC_bytes purpose = {label, sizeof label - 1}, initial = {iv, sizeof iv};
    const TC_bytes empty = {NULL, 0}, fixed = {encoded, sizeof encoded};
    const TC_buffer storage = {encoded, sizeof encoded}, out = {result, sizeof result};
    const struct TC_KBKDF_params params = {TC_KBKDF_COUNTER_32, 0, 0};

    int ok = TC_SSKDF_SHA256(secret, &info, 1, out) == TC_OK;
    if (ok) {
        show(out);
        ok = TC_KBKDF_fixed_input(purpose, info, sizeof result, storage) == TC_OK;
    }
    if (ok) {
        ok = TC_KBKDF_HMAC_SHA256_counter(secret, &params, empty, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    if (ok) {
        ok = TC_KBKDF_HMAC_SHA256_feedback(secret, &params, initial, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    if (ok) {
        ok = TC_KBKDF_HMAC_SHA256_pipeline(secret, &params, fixed, out) == TC_OK;
        if (ok) show(out);
    }
    TC_secure_zero(result, sizeof result);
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

For password input see [PBKDF2](/c/pbkdf2/). For a protocol with
separate extraction and expansion stages see [HKDF](/c/hkdf/).

## Derive more than one block

Request 65 bytes. SHA-256 produces two complete 32-byte blocks and
one byte of a third. Even SHA-512 needs a second block. The library
handles the counter and copies just the requested bytes into the output.

For SSKDF, pass the three spans `v`, an empty span and `1`. They form
the same `v1` as before. The first 32 bytes on the `sskdf-sha256` line
should match the first example. Keep the spans and their contents
stable throughout the call. Use a separate output buffer.

For KBKDF, rebuild the fixed input. The length field now ends in
`00 00 02 08` (520 bits). This changes the first block as well as
the rest of the result. The example uses a 32-bit counter in every mode.

- Counter mode takes an empty prefix, so the counter comes first.
- Feedback places the counter after the IV or the previous output block.
  The HMAC test IV contains one digest's worth of zero bytes.
- Double pipeline places the counter after the current pipeline value.
  Both modes use `TC_KBKDF_CTR_AFTER_ITER` for that position.

### Prepare the CMAC inputs

With CMAC, someone who knows the key and can choose some of the
input may be able to influence the derived key. The example uses the
precautions in [SP 800-108 Rev. 1, sections 4.1–4.3 and 6.7](https://doi.org/10.6028/NIST.SP.800-108r1-upd1).

Compute one block called `K(0)` by running feedback with an empty IV
and the counter disabled. This computes CMAC over the fixed input.
Store the block immediately after those 13 bytes. Counter mode reads
the combined bytes. Feedback uses the block as its IV and reads just
the original 13 bytes as fixed input. Double pipeline also reads only
the original fixed input. The first feedback and pipeline blocks
therefore agree for CMAC. Compare the *second* blocks to see them
diverge.

### Run all 26 combinations

Use the [full build](/c/examples/) with the five SHA variants and all
three KBKDF modes enabled. Check that the CMake options
`TINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS`,
`TINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS` and
`TINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS` each include 256.
The value `128-192-256` enables all three AES key lengths.

Replace `record.c` with the program below and run the same compile
command. Each line contains a name and 130 hex digits. The AES-256
example uses all 32 test bytes. The three-key Triple DES example uses
the first 24 bytes (`00` through `17`). Reserve the SHA-1 and Triple DES
cases for checking legacy data.

```c
#include <tiny_crypto/kdf.h>
#include <tiny_crypto/sskdf.h>
#include <stdio.h>

static const uint8_t label[] = {'r', 'e', 'c', 'o', 'r', 'd'};
static const uint8_t version[] = {'v', '1'};
static const TC_bytes purpose = {label, sizeof label}, info = {version, sizeof version};

static int show(const char *name, const char *mode, TC_status status, TC_buffer out)
{
    if (status != TC_OK) return 0;
    printf("%s-%s ", name, mode);
    for (size_t i = 0; i < out.capacity; ++i)
        printf("%02x", (unsigned)out.data[i]);
    putchar('\n');
    return 1;
}

static int single_step(TC_bytes key, TC_buffer out)
{
    const TC_bytes parts[] = {{version, 1}, {NULL, 0}, {version + 1, 1}};
    return show("sskdf", "sha1", TC_SSKDF_SHA1(key, parts, 3, out), out) &&
           show("sskdf", "sha224", TC_SSKDF_SHA224(key, parts, 3, out), out) &&
           show("sskdf", "sha256", TC_SSKDF_SHA256(key, parts, 3, out), out) &&
           show("sskdf", "sha384", TC_SSKDF_SHA384(key, parts, 3, out), out) &&
           show("sskdf", "sha512", TC_SSKDF_SHA512(key, parts, 3, out), out);
}

typedef TC_status Mode(TC_bytes, const struct TC_KBKDF_params *, TC_bytes, TC_bytes, TC_buffer);
typedef TC_status Pipeline(TC_bytes, const struct TC_KBKDF_params *, TC_bytes, TC_buffer);
enum Family { HMAC, CMAC };

static int derive_modes(const char *name, TC_bytes key, enum Family family, size_t width,
                        Mode *counter, Mode *feedback, Pipeline *pipeline, TC_buffer out)
{
    const struct TC_KBKDF_params params = {TC_KBKDF_COUNTER_32, TC_KBKDF_CTR_AFTER_ITER, 1};
    const struct TC_KBKDF_params no_counter = {0, 0, 0};
    const TC_bytes empty = {NULL, 0};
    enum { fixed_size = TC_KBKDF_FIXED_INPUT_LEN(sizeof label, sizeof version) };
    uint8_t encoded[fixed_size + TC_KBKDF_PRF_MAX] = {0};
    const TC_bytes fixed = {encoded, fixed_size};
    const TC_bytes iv = {encoded + fixed_size, width};
    TC_bytes after = fixed;

    if (width > TC_KBKDF_PRF_MAX ||
        TC_KBKDF_fixed_input(purpose, info, out.capacity,
                             (TC_buffer){encoded, fixed_size}) != TC_OK)
        return 0;

    if (family == CMAC) {
        /* Store K(0) right after the fixed input so counter mode can use both. */
        TC_buffer k0 = {encoded + fixed_size, width};
        if (feedback(key, &no_counter, empty, fixed, k0) != TC_OK) {
            TC_secure_zero(encoded, sizeof encoded);
            return 0;
        }
        after.length += width;
    }

    int ok = show(name, "counter", counter(key, &params, empty, after, out), out) &&
             show(name, "feedback", feedback(key, &params, iv, fixed, out), out) &&
             show(name, "pipeline", pipeline(key, &params, fixed, out), out);
    TC_secure_zero(encoded, sizeof encoded);
    return ok;
}

int main(void)
{
#if TC_AES_SBOX_RUNTIME_TABLES
    TC_AES_init_sbox();
#endif
    uint8_t key[32], result[65];
    for (size_t i = 0; i < sizeof key; ++i)
        key[i] = (uint8_t)i;
    const TC_bytes secret = {key, sizeof key}, triple_des = {key, 24};
    const TC_buffer out = {result, sizeof result};

    int ok = single_step(secret, out) &&
             derive_modes("hmac-sha1", secret, HMAC, 20,
                          TC_KBKDF_HMAC_SHA1_counter, TC_KBKDF_HMAC_SHA1_feedback,
                          TC_KBKDF_HMAC_SHA1_pipeline, out) &&
             derive_modes("hmac-sha224", secret, HMAC, 28,
                          TC_KBKDF_HMAC_SHA224_counter, TC_KBKDF_HMAC_SHA224_feedback,
                          TC_KBKDF_HMAC_SHA224_pipeline, out) &&
             derive_modes("hmac-sha256", secret, HMAC, 32,
                          TC_KBKDF_HMAC_SHA256_counter, TC_KBKDF_HMAC_SHA256_feedback,
                          TC_KBKDF_HMAC_SHA256_pipeline, out) &&
             derive_modes("hmac-sha384", secret, HMAC, 48,
                          TC_KBKDF_HMAC_SHA384_counter, TC_KBKDF_HMAC_SHA384_feedback,
                          TC_KBKDF_HMAC_SHA384_pipeline, out) &&
             derive_modes("hmac-sha512", secret, HMAC, 64,
                          TC_KBKDF_HMAC_SHA512_counter, TC_KBKDF_HMAC_SHA512_feedback,
                          TC_KBKDF_HMAC_SHA512_pipeline, out) &&
             derive_modes("aes256", secret, CMAC, 16,
                          TC_KBKDF_AES_CMAC_counter, TC_KBKDF_AES_CMAC_feedback,
                          TC_KBKDF_AES_CMAC_pipeline, out) &&
             derive_modes("tdea3", triple_des, CMAC, 8,
                          TC_KBKDF_DES_CMAC_counter, TC_KBKDF_DES_CMAC_feedback,
                          TC_KBKDF_DES_CMAC_pipeline, out);
    TC_secure_zero(result, sizeof result);
    TC_secure_zero(key, sizeof key);
    return ok ? 0 : 1;
}
```
