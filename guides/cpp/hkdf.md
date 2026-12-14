<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive separate keys from one shared secret in C++

A client and server have the same [shared secret](/cpp/ec/). They need one
key for requests and another for replies. HKDF uses HMAC to turn the
secret into key bytes. Both peers must agree on the hash, salt, secret,
context bytes (`info`) and requested length for each key.

## Give each direction its own label

Use `tc::hkdf_sha256_derive` for a single output. For two
keys, `directions` calls `tc::hkdf_sha256_extract` once to
produce a 32-byte pseudorandom key (PRK). Each call to
`tc::hkdf_sha256_expand` uses the same PRK with a different label.

Both peers use `example v1 client to server` for requests, even though
the server receives them. Both use `example v1 server to client` for
replies. Leave the string terminator out of each label. The example
checks that the two keys differ and that both expansion and one-shot
derivation reject a zero-byte output.

## Check the result against a test vector

The program takes the inputs from [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1).
The secret has 22 copies of byte `0b`. The salt runs from `00` through
`0c` and the test's `info` runs from `f0` through `f9`. The RFC gives
the 42-byte answer for SHA-256. We reuse those inputs with SHA-224,
SHA-384, SHA-512 and legacy SHA-1 to exercise each variant.

For every hash, `check` derives the same output three ways. First it
passes the secret in one piece. Then it extracts from two pieces and
expands the PRK. Finally it passes both pieces directly to `derive`.
The library reads the first seven bytes followed by the remaining
fifteen. No separator or length field appears between them.

The C++ wrapper takes the PRK as an array reference. The compiler infers
its size `N` from the extract function passed to `check`.

Use the [full native build](/cpp/examples/). Save this program as
`hkdf.cpp`, set `prefix` to the installation directory and compile with
`c++ -std=c++11 -I"$prefix/include" hkdf.cpp "$prefix/lib/libtiny-crypto-c.a" -o hkdf`.
Run `./hkdf`.

```cpp
#include <tiny_crypto/hkdf.hpp>
#include <cstdio>
#include <cstring>

namespace tc = tiny_crypto;

static bool directions(tc::bytes salt, tc::bytes secret)
{
    const uint8_t send[] = "example v1 client to server";
    const uint8_t reply[] = "example v1 server to client";
    const tc::bytes forward{send, sizeof send - 1};
    const tc::bytes reverse{reply, sizeof reply - 1};
    uint8_t prk[TC_SHA256_DIGESTLEN], request[32], response[32];
    const tc::bytes key{prk, sizeof prk};
    bool ok = tc::hkdf_sha256_extract(salt, &secret, 1, prk) == TC_OK &&
              tc::hkdf_sha256_expand(key, forward, {request, sizeof request}) == TC_OK &&
              tc::hkdf_sha256_expand(key, reverse, {response, sizeof response}) == TC_OK &&
              tc::ct_equal({request, sizeof request}, {response, sizeof response}) == TC_MISMATCH &&
              tc::hkdf_sha256_expand(key, forward, {request, 0}) == TC_ERROR &&
              tc::hkdf_sha256_derive(salt, secret, forward, {request, 0}) == TC_ERROR;
    tc::secure_zero({prk, sizeof prk});
    tc::secure_zero({request, sizeof request});
    tc::secure_zero({response, sizeof response});
    return ok;
}

template<size_t N>
bool check(const char *name,
           TC_status (*extract)(tc::bytes, const tc::bytes *, size_t, uint8_t (&)[N]),
           TC_status (*expand)(tc::bytes, tc::bytes, tc::buffer),
           TC_status (*derive)(tc::bytes, const tc::bytes *, size_t, tc::bytes, tc::buffer),
           tc::bytes salt, tc::bytes secret, tc::bytes info)
{
    if (secret.length != 22) return false;
    const tc::bytes parts[] = {{secret.data, 7}, {secret.data + 7, secret.length - 7}};
    uint8_t prk[N], direct[42], split[42], multipart[42];
    bool ok = derive(salt, &secret, 1, info, {direct, sizeof direct}) == TC_OK &&
              extract(salt, parts, 2, prk) == TC_OK &&
              expand({prk, sizeof prk}, info, {split, sizeof split}) == TC_OK &&
              derive(salt, parts, 2, info, {multipart, sizeof multipart}) == TC_OK &&
              std::memcmp(direct, split, sizeof direct) == 0 &&
              std::memcmp(direct, multipart, sizeof direct) == 0;
    if (ok) {
        std::printf("%s ", name);
        for (auto byte : direct)
            std::printf("%02x", static_cast<unsigned>(byte));
        std::putchar('\n');
    }
    tc::secure_zero({prk, sizeof prk});
    tc::secure_zero({direct, sizeof direct});
    tc::secure_zero({split, sizeof split});
    tc::secure_zero({multipart, sizeof multipart});
    return ok;
}

int main()
{
    uint8_t ikm[22];
    std::memset(ikm, 0x0b, sizeof ikm);
    const uint8_t salt_bytes[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const uint8_t info_bytes[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    const tc::bytes salt{salt_bytes, sizeof salt_bytes};
    const tc::bytes secret{ikm, sizeof ikm};
    const tc::bytes info{info_bytes, sizeof info_bytes};

    bool ok = directions(salt, secret) &&
              check("sha1", tc::hkdf_sha1_extract, tc::hkdf_sha1_expand,
                    tc::hkdf_sha1_derive, salt, secret, info) &&
              check("sha224", tc::hkdf_sha224_extract, tc::hkdf_sha224_expand,
                    tc::hkdf_sha224_derive, salt, secret, info) &&
              check("sha256", tc::hkdf_sha256_extract, tc::hkdf_sha256_expand,
                    tc::hkdf_sha256_derive, salt, secret, info) &&
              check("sha384", tc::hkdf_sha384_extract, tc::hkdf_sha384_expand,
                    tc::hkdf_sha384_derive, salt, secret, info) &&
              check("sha512", tc::hkdf_sha512_extract, tc::hkdf_sha512_expand,
                    tc::hkdf_sha512_derive, salt, secret, info);
    tc::secure_zero({ikm, sizeof ikm});
    return ok ? 0 : 1;
}
```

A successful run prints five lines. Compare the `sha256` output with
`3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865`.
Only print derived bytes for public test vectors. A real application
passes the keys to the protocol's [authenticated encryption](/cpp/aead/)
step and wipes each key after its last use.

## Size the buffers and handle errors

Extraction writes one digest. SHA-1, SHA-224, SHA-256, SHA-384 and
SHA-512 use 20, 28, 32, 48 and 64 bytes respectively. Expansion needs
a PRK at least that long. An empty salt selects the RFC's all-zero salt.
Use the salt and labels your protocol specifies.

The output capacity is the exact number of bytes requested. The valid
range is 1 through 255 times the digest length. For SHA-256 that gives
a maximum of 8160 bytes. The 42-byte example takes a full 32-byte block
and ten bytes of the next block.

Keep writable outputs separate from every input, including the array of
spans. Read results only after `TC_OK`. Invalid arguments return
`TC_ERROR` with the previous output unchanged. A later processing failure
wipes the output. One-shot derivation clears its internal PRK. Clear
your own PRK after the last expansion, including on failure.

A custom build needs `TINY_CRYPTO_ENABLE_HMAC`, `TINY_CRYPTO_ENABLE_HKDF`
and the SHA variants you use. For SHA-256 the individual switches are
`TINY_CRYPTO_HKDF_SHA256_EXTRACT`, `TINY_CRYPTO_HKDF_SHA256_EXPAND` and
`TINY_CRYPTO_HKDF_SHA256_DERIVE`. Use the corresponding hash name for
the other variants.
