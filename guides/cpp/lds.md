<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check LDS data group hashes in C++

A Logical Data Structure (LDS) Security Object lists the digest for each
data group the issuer covered. If a reader delivers a group in pieces,
pass them to the hash check in the order they arrived. The check computes
one digest over the whole group.

This synthetic object uses SHA-256. Group 1 contains the three bytes
`abc`. Group 16 has a digest for zero bytes. Group 2 has no entry.
The last two cases matter when you decide whether a document contains
all the groups your application requires.

## Read the object and check a group

Use the [full build](/cpp/api/) and save the program as `lds.cpp`.
Reserve one parser frame per allowed nesting level and share the work
budget across calls. The array overload of `lds::check_hash` counts the
parts for you. Pass `nullptr, 0` for an empty group.

The program reads the same 98-byte object twice. First it reads the
object directly in DER. Then it simulates fragmented CMS content by
putting the first 20 bytes in one OCTET STRING and the remaining
78 bytes in another. The outer tag `24` tells the reader to join them.
These two fragments carry the hash list. The pieces `a` and `bc` carry
the actual group data.

```cpp
#include <tiny_crypto/lds.hpp>
#include <cstdio>
#include <cstring>

namespace lds = tiny_crypto::lds;
using tiny_crypto::bytes;

int main()
{
    const uint8_t der[] = {
        0x30, 0x60, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60,
        0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x4e,
        0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20, 0xba, 0x78, 0x16,
        0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
        0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a,
        0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad, 0x30,
        0x25, 0x02, 0x01, 0x10, 0x04, 0x20, 0xe3, 0xb0, 0xc4, 0x42,
        0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
        0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    uint8_t octets[sizeof der + 6] = {0x24, 102, 0x04, 20};
    std::memcpy(octets + 4, der, 20);
    octets[24] = 0x04;
    octets[25] = 78;
    std::memcpy(octets + 26, der + 20, 78);

    const TC_TLV_limits limits = {512, 512, 64, 8};
    TC_TLV_frame scratch[8];
    const TC_TLV_frames frames = {scratch, 8};
    size_t work = 10000;
    TC_LDS_security_object object, joined;
    uint8_t storage[sizeof octets];
    const bytes raw = {der, sizeof der};
    const bytes content = {octets, sizeof octets};
    const tiny_crypto::buffer output = {storage, sizeof storage};
    if (lds::read(raw, limits, frames, work, object) != TC_TLV_OK ||
        object.version != 0 || object.hash != TC_HASH_SHA256 || object.groups != 0x8001)
        return 1;
    if (lds::read_content(content, limits, frames, work, output, joined) != TC_TLV_OK ||
        joined.encoded.length != sizeof der || std::memcmp(joined.encoded.data, der, sizeof der) != 0)
        return 2;

    bytes expected;
    if (lds::find_hash(object, 1, limits, frames, work, expected) != TC_TLV_OK ||
        expected.length != 32 ||
        lds::find_hash(object, 2, limits, frames, work, expected) != TC_TLV_END)
        return 3;

    const uint8_t abc[] = {'a', 'b', 'c'};
    const bytes parts[] = {{abc, 1}, {abc + 1, 2}};
    const bytes reversed[] = {parts[1], parts[0]};
    int matched;
    if (lds::check_hash(joined, 1, parts, limits, frames, work, matched) != TC_TLV_OK ||
        matched != 1)
        return 4;
    if (lds::check_hash(object, 1, reversed, limits, frames, work, matched) != TC_TLV_OK ||
        matched != 0)
        return 5;
    if (lds::check_hash(object, 2, parts, limits, frames, work, matched) != TC_TLV_END)
        return 6;
    if (lds::check_hash(object, 16, nullptr, 0, limits, frames, work, matched) != TC_TLV_OK ||
        matched != 1)
        return 7;

    work = 0;
    if (lds::find_hash(object, 1, limits, frames, work, expected) != TC_TLV_LIMIT)
        return 8;
    std::puts("LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty");
    return 0;
}
```

## Interpret the comparisons

The program prints `LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty`.

Read `matched` only after `TC_TLV_OK`. An absent group returns
`TC_TLV_END`. The final lookup sets the budget to zero to show
`TC_TLV_LIMIT`, which means the operation could not finish.

The `groups` mask sets bit `n - 1` for group `n`. Here `0x8001` marks
groups 1 and 16. The digest view borrows the object's bytes. Keep
`der` stable for the direct reader. The content reader borrows a single
chunk or joins several in `storage`. Reserve the length of the encoded
OCTET STRING and keep both buffers stable for the lifetime of the view.

Reversing the two pieces of group 1 produces `bca`, so the comparison
finishes with a mismatch. Group 16 matches an empty sequence of pieces.
For group 2 there is no expected digest to compare. Require a positive
match for each mandatory group.

## Use the right bytes

For a real document, authenticate the [CMS signed content](/cpp/cms/)
and validate the signer before trusting this list. Anyone can construct
an unsigned list like the one above. Use the original bytes that the
document profile assigns to each group. Decoding a field and re-encoding
its value can change the bytes covered by the digest.

The reader accepts versions 0 and 1 with 2 to 16 distinct groups numbered
1 through 16. Version 1 also records the LDS and Unicode versions.

## Select the build options

Enable `TINY_CRYPTO_ENABLE_LDS` and BER support for the fragmented input.
Select `read+read-content+hash-find` in `TINY_CRYPTO_LDS_OPERATIONS`
and include SHA-256 in `TINY_CRYPTO_LDS_HASH_CHECK_ALGORITHMS`.
Parsing the algorithm identifier can succeed even when a smaller build
omits the corresponding digest check.
