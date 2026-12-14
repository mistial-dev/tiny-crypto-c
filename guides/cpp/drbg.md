<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Generate random bytes in C++

A deterministic random bit generator (DRBG) expands a secret seed and
updates its state on every request. A `tiny_crypto::DRBG` owns that state.
Keep one instance for related requests. The class prevents copying and
moving, and its destructor clears the state.

## Generate a challenge and fill a larger buffer

Use the [full native build](/cpp/examples/). Save the program as `drbg.cpp`,
set `prefix` to the installation directory and compile with
`c++ -std=c++11 -I"$prefix/include" drbg.cpp "$prefix/lib/libtiny-crypto-c.a" -o drbg`.
Run `./drbg` on Linux or macOS. The entropy callback reads the operating
system's `/dev/urandom` and reports a failure if it receives too few bytes.

The program uses HMAC_DRBG with SHA-256. It asks for a fresh seed before
generating a 32-byte challenge. Then it tries a 65,537-byte request, one
byte over the per-request limit. The same buffer fits a call to `fill`.

```cpp
#include <tiny_crypto/drbg.hpp>
#include <array>
#include <cstdio>
#include <vector>

static TC_status os_entropy(void *, uint8_t *out, size_t length) noexcept
{
    auto file = std::fopen("/dev/urandom", "rb");
    if (!file) return TC_ERROR;
    auto count = std::fread(out, 1, length, file);
    return std::fclose(file) == 0 && count == length ? TC_OK : TC_ERROR;
}

static bool run(tiny_crypto::buffer challenge, tiny_crypto::buffer batch,
                tiny_crypto::buffer sample)
{
    const uint8_t purpose[] = "reader demo";
    const uint8_t label[] = "challenge";
    const uint8_t next[] = "next batch";
    tiny_crypto::drbg_config config{};
    config.mechanism = TC_DRBG_HMAC;
    config.hash = TC_HASH_SHA256;
    config.prediction_resistance = 1;

    tiny_crypto::DRBG rng;
    if (rng.instantiate(config, {os_entropy, nullptr}, {nullptr, 0},
                        {purpose, sizeof purpose - 1}) != TC_DRBG_OK)
        return false;
    if (rng.generate(challenge, true, {label, sizeof label - 1}) != TC_DRBG_OK)
        return false;
    std::printf("Generated %zu bytes\n", challenge.capacity);

    if (rng.generate(batch) != TC_DRBG_LIMIT) return false;
    std::puts("Single request too large");
    if (rng.reseed({next, sizeof next - 1}) != TC_DRBG_OK) return false;
    if (rng.fill(batch) != TC_OK) return false;

    auto source = rng.random_source();
    if (source.fill(source.context, sample.data, sample.capacity) != TC_OK)
        return false;
    std::printf("Filled %zu bytes\n", batch.capacity);
    return true;
}

int main()
{
    std::array<uint8_t, 32> challenge{};
    std::array<uint8_t, 16> sample{};
    std::vector<uint8_t> batch(TC_DRBG_MAX_REQUEST_BYTES + 1);
    bool ok = run({challenge.data(), challenge.size()},
                  {batch.data(), batch.size()}, {sample.data(), sample.size()});
    tiny_crypto::secure_zero({challenge.data(), challenge.size()});
    tiny_crypto::secure_zero({batch.data(), batch.size()});
    tiny_crypto::secure_zero({sample.data(), sample.size()});
    return ok ? 0 : 1;
}
```

Expect `Generated 32 bytes`, `Single request too large` and
`Filled 65537 bytes`. `TC_DRBG_LIMIT` leaves the generator and output
unchanged. `fill` splits this buffer into 65,536 bytes and one byte.
Discard the whole buffer on failure. The caller owns the arrays and
vector, so `main` clears them even when `run` returns early.

## Pass the generator to another function

`random_source()` returns a `TC_random_source` that borrows the generator.
The final 16-byte request calls the adapter's function with its context.
Pass this same pair to C interfaces that expect random bytes. Finish using
it before the generator leaves scope or you call `uninstantiate()`.
Serialize calls that share a generator.

## Decide when to reseed

The public label `reader demo` personalizes the generator. The additional
input `challenge` applies to one request. The OS supplies the secret seed.
Here `config.prediction_resistance = 1` permits a request for fresh
entropy, and `true` in `generate` makes that request.

`reseed` draws fresh entropy immediately, here with the additional input
`next batch`. The automatic `reseed_interval` counts requests, including
each chunk of a large fill. Zero selects 2^48 requests. If the source
fails with `TC_DRBG_ENTROPY`, fix it before retrying. After `TC_DRBG_ERROR`,
instantiate a new generator.

## Choose the mechanism

Value-initialize `tiny_crypto::drbg_config` with `{}` and set these fields.
A disabled mechanism returns `TC_DRBG_UNSUPPORTED`.

| `mechanism` | Other fields |
| --- | --- |
| `TC_DRBG_HMAC` | `hash = TC_HASH_SHA256` |
| `TC_DRBG_HASH` | `hash = TC_HASH_SHA256` |
| `TC_DRBG_CTR` | `aes_key_bytes = 32`, `derivation_function = 1` |

Hash and HMAC accept enabled SHA-1 and SHA-2 digests through SHA-512.
CTR accepts 16-, 24- or 32-byte AES keys. Zero `entropy_bytes` selects the
mechanism's minimum. An empty nonce lets the source supply it when needed.
CTR without the derivation function requires an empty nonce and exactly
the AES key length plus 16 bytes of entropy. The same size caps each
personalization or additional input.
