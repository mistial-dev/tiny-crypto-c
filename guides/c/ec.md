<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a signature and compare P-256 points in C

A signature lets you check whether a message matches a trusted public key.
A key exchange lets two parties derive the same secret. Both tasks use
points on an elliptic curve, but the inputs and outputs differ. Try them
with P-256 and the public test values below.

## Verify the six bytes of `sample`

The first program checks the SHA-256 example in
[RFC 6979, Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5).
It hashes the six letters once. The ECDSA verifier takes that digest,
the signer's public key and the signature. You can check the example
without the private key.

Call `TC_EC_coordinate_bytes` to get the width of one coordinate.
A zero result means this build lacks the curve. For P-256, use the
returned width of 32 bytes to check both input lengths.

- The 65-byte public key begins with `04`, the marker for an uncompressed
  point. The next 32 bytes hold the X coordinate. The last 32 hold Y.
- The 64-byte signature contains two 32-byte integers, `r` followed by
  `s`, most significant byte first. If your format stores them in a
  [DER sequence](/c/der/), decode both integers and left-pad each with
  zeros to 32 bytes.
- The [SHA-256 digest](/c/hash/) is 32 bytes. The second verification
  changes one bit of that digest and keeps both other inputs the same.

```c
#include <tiny_crypto/ec.h>
#include <tiny_crypto/hash.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const uint8_t public_key[] = {
        0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d,
        0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa,
        0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f,
        0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc,
        0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc,
        0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f,
        0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22,
        0x99
    };
    static const uint8_t signature[] = {
        0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd,
        0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
        0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91,
        0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
        0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41,
        0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
        0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06,
        0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8
    };
    const uint8_t message[] = {'s', 'a', 'm', 'p', 'l', 'e'};
    uint8_t digest[TC_SHA256_DIGESTLEN];
    static TC_ECDSA_workspace scratch;
    const TC_bytes key = {public_key, sizeof public_key};
    const TC_bytes hash = {digest, sizeof digest};
    const TC_bytes proof = {signature, sizeof signature};
    const size_t width = TC_EC_coordinate_bytes(TC_EC_P256);
    if (!width || key.length != 1 + 2 * width || proof.length != 2 * width)
        return 1;
    const uint32_t cost = TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_VERIFY);
    TC_work_budget work = {cost};

    if (!cost || TC_SHA256_digest((TC_bytes){message, sizeof message}, digest) != TC_OK)
        return 1;
    if (TC_ECDSA_verify_digest(TC_EC_P256, key, hash, proof,
                            &scratch, &work) != TC_EC_OK) {
        fputs("Original signature failed\n", stderr);
        return 1;
    }

    digest[0] ^= 1;
    work.remaining = cost;
    if (TC_ECDSA_verify_digest(TC_EC_P256, key, hash, proof,
                            &scratch, &work) != TC_EC_INVALID) {
        fputs("Expected a signature mismatch\n", stderr);
        return 1;
    }
    puts("Original verified, changed digest rejected");
    return 0;
}
```

## Build and run

Save the program as `ec_example.c` in the repository root. These commands
install the full profile into a local directory so the headers match the library.

```sh
cmake -S . -B build-ec -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_TARGET=full -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/build-ec/install"
cmake --build build-ec
cmake --install build-ec
cc -std=c99 -Ibuild-ec/install/include ec_example.c \
  build-ec/install/lib/libtiny-crypto-c.a -o ec_example
./ec_example
```

Expect `Original verified, changed digest rejected`. The first check uses
its work allowance. The second gets a fresh allowance because it is an
independent test. Without it, you could mistake a resource limit for
evidence that the message changed. For a real request, keep the total
work within your application's limit.

Trust the public key through your provisioning process or a validated
certificate. A signature can verify under a key supplied by the sender
even if that key belongs to someone else.

## Derive a public key and find the same point three ways

P-256 defines a starting point called `G`. Multiplying it by a private
integer, called a scalar, gives a public key. Use 1 and 2 so you can
predict the result. These tiny scalars are public teaching values.
Use a cryptographic key generator for real keys.

Write each scalar as 32 bytes with the value in the last byte. The
public key for 1 is `G`. The public key for 2 is `2G`. You can also
get `2G` by multiplying `G` by 2 or adding `G` to itself. Compare all
65 bytes with a reference point calculated independently with OpenSSL.

Now use Elliptic Curve Diffie-Hellman (ECDH). The first party combines
1 with the peer's point `2G`. The other combines 2 with `G`. Both
calculate the same point, but ECDH returns only its X coordinate.
Compare those 32 bytes with the reference starting at offset 1,
just after the `04` marker.

Replace `ec_example.c` with this program and repeat the compile and run
commands above. Each operation reuses the same scratch space in sequence.

```c
#include <tiny_crypto/ec.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const uint8_t expected[] = {
        0x04, 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f,
        0x7e, 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a,
        0xc3, 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b,
        0x35, 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99,
        0x78, 0x07, 0x77, 0x55, 0x10, 0xdb, 0x8e, 0xd0,
        0x40, 0x29, 0x3d, 0x9a, 0xc6, 0x9f, 0x74, 0x30,
        0xdb, 0xba, 0x7d, 0xad, 0xe6, 0x3c, 0xe9, 0x82,
        0x29, 0x9e, 0x04, 0xb7, 0x9d, 0x22, 0x78, 0x73,
        0xd1
    };
    static TC_EC_workspace scratch;
    uint8_t one[32] = {0}, two[32] = {0};
    uint8_t generator[65], doubled[65], product[65], sum[65];
    uint8_t first[32], second[32];
    const TC_bytes alice = {one, sizeof one};
    const TC_bytes bob = {two, sizeof two};
    const TC_bytes g = {generator, sizeof generator};
    const TC_bytes peer = {doubled, sizeof doubled};
    const TC_EC_curve curve = TC_EC_P256;
    TC_work_budget work = {0};
    int result = 1;

    one[31] = 1;
    two[31] = 2;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_PUBLIC_KEY);
    if (TC_EC_public_key(curve, alice, (TC_buffer){generator, sizeof generator},
            &scratch, &work) != TC_EC_OK)
        goto cleanup;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_PUBLIC_KEY);
    if (TC_EC_public_key(curve, bob, (TC_buffer){doubled, sizeof doubled},
            &scratch, &work) != TC_EC_OK ||
        memcmp(doubled, expected, sizeof expected) != 0)
        goto cleanup;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_VALIDATE);
    if (TC_EC_validate_public_key(curve, peer, &scratch, &work) != TC_EC_OK)
        goto cleanup;

    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_POINT_MULTIPLY);
    if (TC_EC_point_multiply(curve, bob, g, (TC_buffer){product, sizeof product},
            &scratch, &work) != TC_EC_OK ||
        memcmp(product, expected, sizeof expected) != 0)
        goto cleanup;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_POINT_ADD);
    if (TC_EC_point_add(curve, g, g, (TC_buffer){sum, sizeof sum},
            &scratch, &work) != TC_EC_OK ||
        memcmp(sum, expected, sizeof expected) != 0)
        goto cleanup;

    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_ECDH);
    if (TC_ECDH(curve, alice, peer, (TC_buffer){first, sizeof first},
            &scratch, &work) != TC_EC_OK)
        goto cleanup;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_ECDH);
    if (TC_ECDH(curve, bob, g, (TC_buffer){second, sizeof second},
            &scratch, &work) != TC_EC_OK)
        goto cleanup;
    const TC_bytes x = {first, sizeof first};
    if (TC_ct_equal(x, (TC_bytes){second, sizeof second}) != TC_OK ||
        TC_ct_equal(x, (TC_bytes){expected + 1, sizeof first}) != TC_OK)
        goto cleanup;

    doubled[0] = 0;
    work.remaining = TC_EC_operation_work(curve, TC_EC_OPERATION_VALIDATE);
    if (TC_EC_validate_public_key(curve, peer, &scratch, &work) != TC_EC_INVALID)
        goto cleanup;

    puts("2G and both ECDH secrets matched");
    result = 0;

cleanup:
    TC_secure_zero(one, sizeof one);
    TC_secure_zero(two, sizeof two);
    TC_secure_zero(first, sizeof first);
    TC_secure_zero(second, sizeof second);
    return result;
}
```

Expect `2G and both ECDH secrets matched`. The last test changes the
point marker to zero and requires validation to reject it. Point
validation checks the encoding and curve membership. Your protocol must
also authenticate the peer. Feed the shared secret to the protocol's
[key derivation function](/c/kdf/) and wipe it after use.

## Choose a build and handle failures

These examples use `TINY_CRYPTO_ENABLE_EC`, `TINY_CRYPTO_EC_ENABLE_USE`,
`TINY_CRYPTO_EC_ENABLE_P256` and `TINY_CRYPTO_EC_ENABLE_POINT_OPS`.
Enable `TINY_CRYPTO_ENABLE_SHA256` and `TINY_CRYPTO_SHA256_PUBLIC_ONESHOT`
for the signature example. In a custom build include `p256` in the
public key, validation, ECDH, point and verification curve selections.
`TC_EC_operation_work` returns zero for an unavailable operation.

Keep the work counter, scratch space and writable buffers separate from
one another and from the inputs. The examples use static scratch space
for one operation at a time. Give each concurrent call its own workspace.

- `TC_EC_OK` means you can use the result.
- `TC_EC_INVALID` rejects a malformed or invalid key or signature.
- `TC_EC_LIMIT` means the output buffer or work allowance was too small.
- `TC_EC_ARGUMENT` calls for checking pointers, lengths and buffer overlap.
- `TC_EC_UNSUPPORTED` calls for checking the selected curve and operation.
