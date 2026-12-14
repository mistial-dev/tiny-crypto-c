<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive separate keys from one shared secret in C

A client and server have the same [shared secret](/c/ec/). They need one
key for requests and another for replies. HKDF uses HMAC to turn the
secret into key bytes. Both peers must agree on the hash, salt, secret,
context bytes (`info`) and requested length for each key.

## Give each direction its own label

Use `TC_HKDF_SHA256_derive` for a single output. For two
keys, `directions` calls `TC_HKDF_SHA256_extract` once to
produce a 32-byte pseudorandom key (PRK). Each call to
`TC_HKDF_SHA256_expand` uses the same PRK with a different label.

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

The C helper reserves space for the largest PRK. It passes only the
bytes written by the selected extract function to expand.

Use the [full native build](/c/examples/). Save this program as
`hkdf.c`, set `prefix` to the installation directory and compile with
`cc -std=c99 -I"$prefix/include" hkdf.c "$prefix/lib/libtiny-crypto-c.a" -o hkdf`.
Run `./hkdf`.

```c
#include <tiny_crypto/hkdf.h>
#include <stdio.h>
#include <string.h>

static int directions(TC_bytes salt, TC_bytes secret)
{
    const uint8_t send[] = "example v1 client to server";
    const uint8_t reply[] = "example v1 server to client";
    const TC_bytes forward = {send, sizeof send - 1};
    const TC_bytes reverse = {reply, sizeof reply - 1};
    uint8_t prk[TC_SHA256_DIGESTLEN], request[32], response[32];
    const TC_bytes key = {prk, sizeof prk};
    int ok = TC_HKDF_SHA256_extract(salt, &secret, 1, prk) == TC_OK &&
             TC_HKDF_SHA256_expand(key, forward, (TC_buffer){request, sizeof request}) == TC_OK &&
             TC_HKDF_SHA256_expand(key, reverse, (TC_buffer){response, sizeof response}) == TC_OK &&
             TC_ct_equal((TC_bytes){request, sizeof request},
                         (TC_bytes){response, sizeof response}) == TC_MISMATCH &&
             TC_HKDF_SHA256_expand(key, forward, (TC_buffer){request, 0}) == TC_ERROR &&
             TC_HKDF_SHA256_derive(salt, &secret, 1, forward, (TC_buffer){request, 0}) == TC_ERROR;
    TC_secure_zero(prk, sizeof prk);
    TC_secure_zero(request, sizeof request);
    TC_secure_zero(response, sizeof response);
    return ok;
}

typedef TC_status Extract(TC_bytes, const TC_bytes *, size_t, uint8_t *);
typedef TC_status Expand(TC_bytes, TC_bytes, TC_buffer);
typedef TC_status Derive(TC_bytes, const TC_bytes *, size_t, TC_bytes, TC_buffer);

static int check(const char *name, size_t width, Extract *extract, Expand *expand,
                 Derive *derive, TC_bytes salt, TC_bytes secret, TC_bytes info)
{
    if (secret.length != 22) return 0;
    const TC_bytes parts[] = {{secret.data, 7}, {secret.data + 7, secret.length - 7}};
    uint8_t prk[TC_SHA512_DIGESTLEN], direct[42], split[42], multipart[42];
    int ok = derive(salt, &secret, 1, info, (TC_buffer){direct, sizeof direct}) == TC_OK &&
             extract(salt, parts, 2, prk) == TC_OK &&
             expand((TC_bytes){prk, width}, info, (TC_buffer){split, sizeof split}) == TC_OK &&
             derive(salt, parts, 2, info, (TC_buffer){multipart, sizeof multipart}) == TC_OK &&
             memcmp(direct, split, sizeof direct) == 0 &&
             memcmp(direct, multipart, sizeof direct) == 0;
    if (ok) {
        printf("%s ", name);
        for (size_t i = 0; i < sizeof direct; ++i)
            printf("%02x", (unsigned)direct[i]);
        putchar('\n');
    }
    TC_secure_zero(prk, sizeof prk);
    TC_secure_zero(direct, sizeof direct);
    TC_secure_zero(split, sizeof split);
    TC_secure_zero(multipart, sizeof multipart);
    return ok;
}

int main(void)
{
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof ikm);
    const uint8_t salt_bytes[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const uint8_t info_bytes[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    const TC_bytes salt = {salt_bytes, sizeof salt_bytes};
    const TC_bytes secret = {ikm, sizeof ikm};
    const TC_bytes info = {info_bytes, sizeof info_bytes};

    int ok = directions(salt, secret) &&
             check("sha1", TC_SHA1_DIGESTLEN, TC_HKDF_SHA1_extract, TC_HKDF_SHA1_expand,
                   TC_HKDF_SHA1_derive, salt, secret, info) &&
             check("sha224", TC_SHA224_DIGESTLEN, TC_HKDF_SHA224_extract, TC_HKDF_SHA224_expand,
                   TC_HKDF_SHA224_derive, salt, secret, info) &&
             check("sha256", TC_SHA256_DIGESTLEN, TC_HKDF_SHA256_extract, TC_HKDF_SHA256_expand,
                   TC_HKDF_SHA256_derive, salt, secret, info) &&
             check("sha384", TC_SHA384_DIGESTLEN, TC_HKDF_SHA384_extract, TC_HKDF_SHA384_expand,
                   TC_HKDF_SHA384_derive, salt, secret, info) &&
             check("sha512", TC_SHA512_DIGESTLEN, TC_HKDF_SHA512_extract, TC_HKDF_SHA512_expand,
                   TC_HKDF_SHA512_derive, salt, secret, info);
    TC_secure_zero(ikm, sizeof ikm);
    return ok ? 0 : 1;
}
```

A successful run prints five lines. Compare the `sha256` output with
`3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865`.
Only print derived bytes for public test vectors. A real application
passes the keys to the protocol's [authenticated encryption](/c/aead/)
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
