<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Generate random bytes in C

A deterministic random bit generator (DRBG) starts with a secret seed
and updates its state with each request. This example uses HMAC_DRBG
with SHA-256. It draws the seed and nonce from `/dev/urandom` on Linux
or macOS. On a microcontroller, replace `os_entropy` with a source that
can supply the required entropy. A short read must fail the request.

## Generate a challenge and fill a larger buffer

Use the [full native build](/c/examples/). Save the program as `drbg.c`,
set `prefix` to the installation directory and compile with
`cc -std=c99 -I"$prefix/include" drbg.c "$prefix/lib/libtiny-crypto-c.a" -o drbg`.
Run `./drbg`.

The first request asks for 32 bytes and requires fresh entropy. The next
asks for one byte over the single-request limit of 65,536. After checking
the error, the program reseeds explicitly and fills the same buffer in two
requests. The large test buffer has static storage to keep it off the stack.

```c
#include <tiny_crypto/drbg.h>
#include <stdio.h>

static TC_status os_entropy(void *context, uint8_t *out, size_t length)
{
    (void)context;
    FILE *file = fopen("/dev/urandom", "rb");
    if (!file) return TC_ERROR;
    size_t count = fread(out, 1, length, file);
    return fclose(file) == 0 && count == length ? TC_OK : TC_ERROR;
}

int main(void)
{
    static uint8_t batch[TC_DRBG_MAX_REQUEST_BYTES + 1];
    uint8_t challenge[32], sample[16];
    const uint8_t purpose[] = "reader demo";
    const uint8_t label[] = "challenge";
    const uint8_t next[] = "next batch";
    const TC_bytes empty = {NULL, 0};
    const TC_random_source entropy = {os_entropy, NULL};
    TC_DRBG_config config = {0};
    config.mechanism = TC_DRBG_HMAC;
    config.hash = TC_HASH_SHA256;
    config.prediction_resistance = 1;
    TC_DRBG rng;
    int result = 1;

    if (TC_DRBG_instantiate(&rng, &config, entropy, empty,
            (TC_bytes){purpose, sizeof purpose - 1}) != TC_DRBG_OK)
        goto done;
    if (TC_DRBG_generate(&rng, (TC_buffer){challenge, sizeof challenge}, 1,
            (TC_bytes){label, sizeof label - 1}) != TC_DRBG_OK)
        goto done;
    printf("Generated %zu bytes\n", sizeof challenge);

    if (TC_DRBG_generate(&rng, (TC_buffer){batch, sizeof batch}, 0, empty)
            != TC_DRBG_LIMIT)
        goto done;
    puts("Single request too large");
    if (TC_DRBG_reseed(&rng, (TC_bytes){next, sizeof next - 1}) != TC_DRBG_OK)
        goto done;
    if (TC_DRBG_random(&rng, batch, sizeof batch) != TC_OK)
        goto done;

    TC_random_source source = TC_DRBG_random_source(&rng);
    if (source.fill(source.context, sample, sizeof sample) != TC_OK)
        goto done;
    printf("Filled %zu bytes\n", sizeof batch);
    result = 0;
done:
    TC_DRBG_uninstantiate(&rng);
    TC_secure_zero(challenge, sizeof challenge);
    TC_secure_zero(batch, sizeof batch);
    TC_secure_zero(sample, sizeof sample);
    return result;
}
```

Expect `Generated 32 bytes`, `Single request too large` and
`Filled 65537 bytes`. `TC_DRBG_LIMIT` leaves the state and destination
unchanged. `TC_DRBG_random` splits this buffer into 65,536 bytes and one
byte. It returns a single success or failure status. Discard the whole
destination if any part fails.

## Pass the generator to another function

`TC_DRBG_random_source` returns a function pointer and a context pointer.
The final 16-byte request demonstrates how a caller uses this pair. Pass
the pair directly to an API that accepts `TC_random_source`. It borrows
`rng`, so finish every call before `TC_DRBG_uninstantiate` wipes the
generator. Serialize calls that share one generator. Never copy its state.

## Decide when to reseed

The personalization string `reader demo` identifies this generator.
`challenge` applies to one request. Both labels can be public. The
operating system provides the secret seed. The example excludes the
terminating zero from each string.

`config.prediction_resistance = 1` permits the third argument of
`TC_DRBG_generate` to request an immediate reseed. `TC_DRBG_reseed` draws
fresh entropy independently, here with the additional input `next batch`.
The automatic `reseed_interval` counts requests, including each chunk of
a large fill. Zero selects the default interval of 2^48 requests.
`TC_DRBG_ENTROPY` means the source failed. Fix the source before retrying.
After `TC_DRBG_ERROR`, instantiate a new generator.

## Choose the mechanism

Start with a zeroed `TC_DRBG_config`. Set the following fields for a
mechanism included in your build. A disabled mechanism returns
`TC_DRBG_UNSUPPORTED`.

| `mechanism` | Other fields |
| --- | --- |
| `TC_DRBG_HMAC` | `hash = TC_HASH_SHA256` |
| `TC_DRBG_HASH` | `hash = TC_HASH_SHA256` |
| `TC_DRBG_CTR` | `aes_key_bytes = 32`, `derivation_function = 1` |

Hash and HMAC accept enabled SHA-1 and SHA-2 digests through SHA-512.
CTR accepts 16-, 24- or 32-byte AES keys. Zero `entropy_bytes` selects the
mechanism's minimum. Leave the nonce empty to draw it when required.
CTR without the derivation function takes no nonce. Its seed must be
exactly the AES key length plus 16 bytes, which also limits each
personalization or additional input.
