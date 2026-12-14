<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

## Try both encodings in C++

Use the full build and save this program as `identify.cpp`. The reader
returns a view of each field. That means it points into the arrays you
give it. Keep both arrays alive while you inspect the results.

```cpp
#include <tiny_crypto/der.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t first[] = {
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
    };
    const uint8_t second[] = {
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00
    };
    tiny_crypto::der::algorithm a, b;
    if (tiny_crypto::der::read_algorithm_identifier({first, sizeof first}, a) != TC_TLV_OK ||
        tiny_crypto::der::read_algorithm_identifier({second, sizeof second}, b) != TC_TLV_OK)
        return 1;

    if (a.oid.length != 9 || b.oid.length != 9 ||
        std::memcmp(a.oid.data, first + 4, 9) || std::memcmp(b.oid.data, first + 4, 9))
        return 2;
    if (a.parameters.length != 0 || b.parameters.length != 2 ||
        b.parameters.data[0] != 0x05 || b.parameters.data[1] != 0x00)
        return 3;

    if (tiny_crypto::der::read_algorithm_identifier({second, sizeof second - 1}, b) != TC_TLV_INVALID)
        return 4;
    std::puts("SHA-256, absent and NULL, truncation rejected");
    return 0;
}
```

The comparison starts at `first + 4` because the first four bytes describe
the sequence and OID. The reader returns just the nine OID bytes. It
keeps the tag and length of the parameter, so you can tell which row
you received.

The last call hides the final byte. The sequence still promises 13 bytes
but only 12 remain. Expect the program to print one line and exit with
status zero. If it returns 4, the truncation check failed.

## Read one field at a time

Save each remaining example as a separate program. Start with the bytes
`30 04 02 02 00 80`. The SEQUENCE holds one INTEGER. The first two
bytes describe the container. The next two give the type and length of
its only member. That leaves `00 80` for the value.

Why keep the zero? DER uses the high bit to mark negative integers.
With the zero, the value is 128. Without it, the same final byte means
−128. The magnitude reader drops the sign byte after checking the sign.
Use the contents readers when a [TLV reader](/cpp/tlv/) has already
removed the tag and length.

```cpp
#include <tiny_crypto/der.hpp>
#include <cstdio>

namespace der = tiny_crypto::der;
using tiny_crypto::bytes;

int main()
{
    const uint8_t sequence[] = {0x30, 4, 2, 2, 0, 0x80};
    const uint8_t negative[] = {2, 1, 0x80};
    bytes member, contents, magnitude;
    uint32_t value, from_contents;
    int sign;
    if (der::read_sequence({sequence, sizeof sequence}, member) != TC_TLV_OK ||
        der::read_integer(member, contents, sign) != TC_TLV_OK || sign ||
        der::check_integer_contents(contents) != TC_TLV_OK || contents.length != 2 ||
        der::read_positive_integer(member, magnitude) != TC_TLV_OK ||
        magnitude.length != 1 || magnitude.data[0] != 0x80 ||
        der::read_uint32(member, value) != TC_TLV_OK || value != 128 ||
        der::read_uint32_contents(contents, from_contents) != TC_TLV_OK || from_contents != value)
        return 1;
    if (der::read_uint32({negative, sizeof negative}, value) != TC_TLV_INVALID)
        return 2;

    const uint8_t flags[] = {0x31, 3, 1, 1, 0xff};
    const uint8_t identifier[] = {6, 3, 0x2a, 3, 4};
    const uint8_t empty[] = {5, 0};
    bytes oid;
    int enabled;
    if (der::read_set({flags, sizeof flags}, member) != TC_TLV_OK ||
        der::read_boolean(member, enabled) != TC_TLV_OK || !enabled ||
        der::read_oid({identifier, sizeof identifier}, oid) != TC_TLV_OK ||
        der::check_oid_contents(oid) != TC_TLV_OK || oid.length != 3 ||
        oid.data[0] != 42 || oid.data[1] != 3 || oid.data[2] != 4 ||
        der::check_null({empty, sizeof empty}) != TC_TLV_OK)
        return 3;

    const uint8_t packed[] = {3, 2, 3, 0xa0};
    const uint8_t signature[] = {0x30, 7, 2, 2, 0, 0x80, 2, 1, 3};
    bytes bits;
    unsigned unused;
    der::signature_pair pair;
    if (der::read_bit_string({packed, sizeof packed}, bits, unused) != TC_TLV_OK ||
        bits.length != 1 || bits.data[0] != 0xa0 || unused != 3 ||
        der::read_ecdsa_signature({signature, sizeof signature}, pair) != TC_TLV_OK ||
        pair.r.length != 1 || pair.r.data[0] != 128 ||
        pair.s.length != 1 || pair.s.data[0] != 3)
        return 4;
    std::puts("128, true, 1.2.3.4, 5 bits, r=128 s=3");
    return 0;
}
```

The SET contains one true flag. The OID begins with 42 because DER packs
the first two numbers into one value, `40 × 1 + 2`. The BIT STRING has
three unused bits at the end, leaving the five bits `10100`. The ECDSA
reader gives you two unsigned numbers. Before [verifying a signature](/cpp/ec/),
pad each number on the left to the width required by the curve.

## Compare public fields in two RSA containers

A certificate carries a SubjectPublicKeyInfo structure. A PKCS #8 file
wraps a private key. To check which public fields they share, open each
wrapper and check the algorithm before reading the inner PKCS #1 values.
These tiny teaching keys are only useful for practicing the format.

```cpp
#include <tiny_crypto/der.hpp>
#include <cstdio>
#include <cstring>

namespace der = tiny_crypto::der;

static bool is_rsa(der::algorithm alg)
{
    const uint8_t rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1};
    return alg.oid.length == sizeof rsa && !std::memcmp(alg.oid.data, rsa, sizeof rsa) &&
           der::check_null(alg.parameters) == TC_TLV_OK;
}

int main()
{
    uint8_t spki[] = {
        0x30, 0x1b, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0,
        3, 10, 0, 0x30, 7, 2, 2, 0x0c, 0xa1, 2, 1, 17
    };
    const uint8_t pkcs8[] = {
        0x30, 0x33, 2, 1, 0, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0,
        4, 31, 0x30, 29, 2, 1, 0, 2, 2, 0x0c, 0xa1, 2, 1, 17, 2, 2, 0x0a, 0xc1,
        2, 1, 61, 2, 1, 53, 2, 1, 53, 2, 1, 49, 2, 1, 38
    };
    der::public_key subject;
    der::private_key info;
    if (der::read_subject_public_key({spki, sizeof spki}, subject) != TC_TLV_OK ||
        der::read_private_key_info({pkcs8, sizeof pkcs8}, info) != TC_TLV_OK ||
        !is_rsa(subject.algorithm) || !is_rsa(info.algorithm))
        return 1;

    der::rsa_public_key pub;
    der::rsa_private_key priv;
    if (der::read_rsa_public(subject.key, pub) != TC_TLV_OK ||
        der::read_rsa_private(info.key, priv) != TC_TLV_OK)
        return 2;
    if (pub.modulus.length != 2 || pub.modulus.data[0] != 0x0c || pub.modulus.data[1] != 0xa1 ||
        pub.exponent.length != 1 || pub.exponent.data[0] != 17 ||
        priv.modulus.length != pub.modulus.length ||
        std::memcmp(priv.modulus.data, pub.modulus.data, pub.modulus.length) ||
        priv.public_exponent.length != 1 || priv.public_exponent.data[0] != pub.exponent.data[0])
        return 3;
    // In this sample byte 19 counts unused bits. Clear the padding bit too.
    spki[19] = 1;
    spki[28] &= 0xfe;
    if (der::read_subject_public_key({spki, sizeof spki}, subject) != TC_TLV_INVALID)
        return 4;
    std::puts("Matching public fields, n=3233 e=17");
    return 0;
}
```

The subject key reader checks that the BIT STRING ends on a byte boundary.
The example expects `rsaEncryption` with explicit NULL parameters. It
compares the modulus and public exponent only. A match still leaves the
private key mathematics and [certificate trust](/cpp/x509-checks/) to verify.
Keep the input buffers alive while using these views and clear private
material once you finish with it.
