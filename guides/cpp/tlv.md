<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read one TLV record and find the next in C++

A reader receives seven bytes, `30 03 04 01 41 05 00`. They contain
two tag-length-value (TLV) objects. The first two bytes already tell
you how many more bytes the first object needs.

- `30 03` introduces a sequence containing three bytes.
- `04 01 41` is its only child, an octet string with the value `41`
  (ASCII `A`).
- `05 00` is a separate ASN.1 NULL with an empty value.

## Choose how much to check

Use `tlv::read_header` when only the first two bytes have arrived.
The header declares three content bytes even though they are still
missing. Once the contents arrive, `tlv::read` checks that all three
fit in the input. Use `tlv::read_tree` to check that each child
also fits inside its parent.

Save the program as `read.cpp`. With `prefix` set to the
[full native build](/cpp/examples/) installation directory, compile with
`c++ -std=c++11 -I"$prefix/include" read.cpp "$prefix/lib/libtiny-crypto-c.a" -o read`
and run `./read`.

```cpp
#include <tiny_crypto/tlv.hpp>
#include <cstdio>

namespace tc = tiny_crypto;

int main()
{
    const uint8_t data[] = {0x30, 3, 4, 1, 0x41, 5, 0};
    const tc::bytes input = {data, sizeof data};
    const TC_TLV_limits limits = {64, 32, 8, 4};
    TC_TLV_frame storage[4];
    const auto frames = tc::tlv::make_frames(storage);
    TC_TLV_header header;
    TC_TLV_element outer, tree, next;

    if (tc::tlv::read_header({data, 2}, TC_TLV_DER, limits, header) != TC_TLV_OK ||
        header.tag_length != 1 || header.tag[0] != 0x30 ||
        header.header_length != 2 || header.length != 3)
        return 1;
    if (tc::tlv::read(input, TC_TLV_DER, limits, outer) != TC_TLV_OK ||
        outer.encoded.length != 5 || outer.value.length != 3)
        return 1;
    if (tc::tlv::read_tree(input, TC_TLV_DER, limits, frames, tree) != TC_TLV_OK ||
        tree.encoded.length != outer.encoded.length || tree.value.length != 3 ||
        tree.value.data != data + header.header_length)
        return 1;

    const size_t used = tree.encoded.length;
    const tc::bytes rest = {input.data + used, input.length - used};
    if (tc::tlv::read(rest, TC_TLV_DER, limits, next) != TC_TLV_OK ||
        next.header.tag[0] != 5 || next.value.length != 0 ||
        next.encoded.length != rest.length)
        return 1;
    std::puts("First object uses 5 bytes. The next object is NULL.");

    const uint8_t broken[] = {0x30, 3, 4, 2, 0x41};
    const tc::bytes bad = {broken, sizeof broken};
    if (tc::tlv::read(bad, TC_TLV_DER, limits, outer) != TC_TLV_OK ||
        tc::tlv::read_tree(bad, TC_TLV_DER, limits, frames, tree) != TC_TLV_INVALID)
        return 1;
    std::puts("Tree check rejected a child that exceeds its parent.");

    const uint8_t indefinite[] = {0x30, 0x80, 4, 1, 0x41, 0, 0};
    const tc::bytes ber = {indefinite, sizeof indefinite};
    if (tc::tlv::read(ber, TC_TLV_BER, limits, outer) != TC_TLV_UNSUPPORTED ||
        tc::tlv::read_tree(ber, TC_TLV_BER, limits, frames, tree) != TC_TLV_OK ||
        !tree.header.indefinite || tree.value.length != 3 || tree.encoded.length != 7)
        return 1;
    std::puts("BER value uses 3 bytes. Its encoding uses 7.");
    return 0;
}
```

## Interpret the boundaries

The first line confirms that the next object starts at offset five.
Advance by `encoded.length` because it includes the header. Advancing
by `value.length` alone would put you inside the first object.
For a format that permits exactly one object, reject any bytes left
over after the read.

The second case changes the child's length from one to two. The
sequence itself is complete, so the shallow read succeeds. Only one
byte remains for the child inside that sequence. A tree read returns
`TC_TLV_INVALID` because more bytes outside the sequence cannot fix it.
A truncated outer object instead returns `TC_TLV_MORE`.

The last case uses BER. The length byte `80` means the sequence ends
at an end-of-contents marker, `00 00`. The tree reader includes that
marker in the seven encoded bytes and excludes it from the three
value bytes. Choose the encoding specified by your format. DER requires
a definite length.

Keep the original input alive and unchanged while using the returned
views. Check the status before reading any output. Framing checks
alone cannot establish the meaning of an encoded value. See
[DER values](/cpp/der/) for the next step.

## Bound the work

The example allows 64 input bytes, 32 bytes per value, eight elements
and four levels of constructed objects. Each open level needs a scratch
frame. A limit of zero permits zero of that resource. Treat
`TC_TLV_LIMIT` as a failed read.

Enable `TINY_CRYPTO_ENABLE_TLV` and `TINY_CRYPTO_TLV_ENABLE_BER`.
Use `all-enabled` for `TINY_CRYPTO_TLV_HEADER_PROFILES`,
`TINY_CRYPTO_TLV_READ_PROFILES` and `TINY_CRYPTO_TLV_TREE_PROFILES`
to build these readers.

## Encode a field and check output capacity

Enable `TINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled` for the following program.

A tag-length-value (TLV) object starts with a tag identifying the field,
followed by the number of payload bytes and then the payload. Pass
`tag` in its encoded form. Keep both input spans separate from the
destination. Use `tlv::encoded_size` to size the entire object and
declare `size_t written = 0` for the result.

```cpp
#include <tiny_crypto/tlv.hpp>
#include <cstdio>
#include <cstring>

int main()
{
    const uint8_t field[] = {0x53}, data[] = {1, 2};
    const tiny_crypto::bytes tag{field, sizeof field}, value{data, sizeof data};
    uint8_t encoded[4];
    const tiny_crypto::buffer output{encoded, sizeof encoded};
    const uint8_t expected[] = {0x53, 2, 1, 2};
    size_t needed = 0, written = 0;

    if (tiny_crypto::tlv::encoded_size(tag, value.length, TC_TLV_ISO7816, needed) != TC_TLV_OK ||
        needed != sizeof encoded)
        return 1;
    auto status = tiny_crypto::tlv::encode(tag, value, TC_TLV_ISO7816, output, written);
    if (status != TC_TLV_OK || written != needed ||
        std::memcmp(encoded, expected, written) != 0)
        return 1;

    const uint8_t octets[] = {4}, content[] = {0x2a, 0x2b};
    status = tiny_crypto::tlv::encode({octets, 1}, {content, 2}, TC_TLV_DER,
                                      {encoded, 3}, written);
    if (status != TC_TLV_LIMIT || written != needed ||
        std::memcmp(encoded, expected, written) != 0)
        return 1;
    std::puts("Encoded the field and preserved it on a short write.");
    return 0;
}
```

For the ISO 7816 call above, tag `53` and payload `01 02` produce
`53 02 01 02`. Advance your output position by `written` only after
`TC_TLV_OK`. To nest objects, include each child's tag and length
when computing the parent's payload size.

The last call selects DER and encodes the two-byte string `2a 2b`
with tag `04`. The result needs four bytes. With only three available,
the encoder returns `TC_TLV_LIMIT` and leaves both the destination and
`written` unchanged.

See the [C++ reference](/cpp/#tlv-framing-and-der-values) for the surrounding API.

## Read siblings and process a split message

The next message contains `30 04 04 02 41 42 05 00`. The sequence
now holds an octet string with two bytes, `AB`. The final `05 00`
is still a separate root. A child reader stops at the end of the
sequence, so the root reader can resume at the NULL.

Choose a cursor when you know which fields you want. Each child cursor
counts its own siblings. To enforce a single element count across the
message, walk the entire input or feed a stream. Both issue a begin
event for each header, value events for primitive content and a close
event for each completed object. A single value can span several events.

Run this program separately with the same compiler settings. The full
build enables the DER cursor, walk and stream. One frame is enough
because only the sequence opens a constructed level.

```cpp
#include <tiny_crypto/tlv.hpp>
#include <cstdio>
#include <cstring>

namespace tc = tiny_crypto;

struct Summary {
    size_t begins, closes, used;
    uint8_t value[2];
    int overflow;
};

static void collect(void *context, const TC_TLV_event *event) noexcept
{
    auto *s = static_cast<Summary *>(context);
    if (event->kind == TC_TLV_BEGIN) {
        ++s->begins;
    } else if (event->kind == TC_TLV_CLOSE) {
        ++s->closes;
    } else if (event->bytes.length > sizeof s->value - s->used) {
        s->overflow = 1;
    } else if (event->bytes.length) {
        std::memcpy(s->value + s->used, event->bytes.data, event->bytes.length);
        s->used += event->bytes.length;
    }
}

static bool complete(const Summary *s)
{
    return !s->overflow && s->begins == 3 && s->closes == 3 &&
           s->used == 2 && std::memcmp(s->value, "AB", 2) == 0;
}

int main()
{
    const uint8_t data[] = {0x30, 4, 4, 2, 0x41, 0x42, 5, 0};
    const tc::bytes input = {data, sizeof data};
    const TC_TLV_limits limits = {sizeof data, 4, 3, 1};
    tc::TLVReader roots, children;
    TC_TLV_element item;
    if (roots.init(input, TC_TLV_DER, limits) != TC_TLV_OK ||
        roots.next(item) != TC_TLV_OK || item.header.tag[0] != 0x30 ||
        children.init_child(roots, item) != TC_TLV_OK ||
        children.next(item) != TC_TLV_OK || item.header.tag[0] != 4 ||
        item.value.length != 2 || std::memcmp(item.value.data, "AB", 2) != 0 ||
        children.next(item) != TC_TLV_END ||
        roots.next(item) != TC_TLV_OK || item.header.tag[0] != 5 ||
        item.value.length || roots.next(item) != TC_TLV_END)
        return 1;

    TC_TLV_frame frame;
    const TC_TLV_frames storage = {&frame, 1};
    Summary whole{}, split{};
    if (tc::tlv::walk(input, TC_TLV_DER, limits, storage, collect, &whole) != TC_TLV_OK ||
        !complete(&whole))
        return 1;

    tc::TLVStream stream;
    if (stream.init(TC_TLV_DER, limits, storage) != TC_TLV_OK)
        return 1;
    for (size_t i = 0; i < sizeof data; ++i) {
        const tc::bytes chunk = {data + i, 1};
        const TC_TLV_result status = stream.feed(chunk, collect, &split);
        if (status != TC_TLV_OK && status != TC_TLV_MORE)
            return 1;
    }
    if (stream.finish() != TC_TLV_OK || !complete(&split))
        return 1;

    const tc::bytes prefix = {data, sizeof data - 1};
    if (stream.init(TC_TLV_DER, limits, storage) != TC_TLV_OK ||
        stream.feed(prefix) != TC_TLV_MORE ||
        stream.finish() != TC_TLV_INVALID)
        return 1;
    std::puts("2 roots, 1 child, AB");
    return 0;
}
```

The program prints `2 roots, 1 child, AB`. The last test deliberately
leaves out the NULL length byte. Both value bytes have already arrived,
but the message is incomplete. Keep any application changes pending
until the walk or stream finish succeeds. A feed that returns
`TC_TLV_MORE` has consumed its chunk. Send the next bytes once.

The cursor checks the expected fields. The traversal checks framing.
For example, an application expecting a single sequence should reject
the extra NULL even though its encoding is valid. See the
[DER guide](/cpp/der/) for checks on individual values.
