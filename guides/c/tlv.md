<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read one TLV record and find the next in C

A reader receives seven bytes, `30 03 04 01 41 05 00`. They contain
two tag-length-value (TLV) objects. The first two bytes already tell
you how many more bytes the first object needs.

- `30 03` introduces a sequence containing three bytes.
- `04 01 41` is its only child, an octet string with the value `41`
  (ASCII `A`).
- `05 00` is a separate ASN.1 NULL with an empty value.

## Choose how much to check

Use `TC_TLV_header_read` when only the first two bytes have arrived.
The header declares three content bytes even though they are still
missing. Once the contents arrive, `TC_TLV_read` checks that all three
fit in the input. Use `TC_TLV_read_tree` to check that each child
also fits inside its parent.

Save the program as `read.c`. With `prefix` set to the
[full native build](/c/examples/) installation directory, compile with
`cc -std=c99 -I"$prefix/include" read.c "$prefix/lib/libtiny-crypto-c.a" -o read`
and run `./read`.

```c
#include <tiny_crypto/tlv.h>
#include <stdio.h>

int main(void)
{
    const uint8_t data[] = {0x30, 3, 4, 1, 0x41, 5, 0};
    const TC_bytes input = {data, sizeof data};
    const TC_TLV_limits limits = {64, 32, 8, 4};
    TC_TLV_frame storage[4];
    const TC_TLV_frames frames = {storage, 4};
    TC_TLV_header header;
    TC_TLV_element outer, tree, next;

    if (TC_TLV_header_read((TC_bytes){data, 2}, TC_TLV_DER, &limits, &header) != TC_TLV_OK ||
        header.tag_length != 1 || header.tag[0] != 0x30 ||
        header.header_length != 2 || header.length != 3)
        return 1;
    if (TC_TLV_read(input, TC_TLV_DER, &limits, &outer) != TC_TLV_OK ||
        outer.encoded.length != 5 || outer.value.length != 3)
        return 1;
    if (TC_TLV_read_tree(input, TC_TLV_DER, &limits, frames, &tree) != TC_TLV_OK ||
        tree.encoded.length != outer.encoded.length || tree.value.length != 3 ||
        tree.value.data != data + header.header_length)
        return 1;

    const size_t used = tree.encoded.length;
    const TC_bytes rest = {input.data + used, input.length - used};
    if (TC_TLV_read(rest, TC_TLV_DER, &limits, &next) != TC_TLV_OK ||
        next.header.tag[0] != 5 || next.value.length != 0 ||
        next.encoded.length != rest.length)
        return 1;
    puts("First object uses 5 bytes. The next object is NULL.");

    const uint8_t broken[] = {0x30, 3, 4, 2, 0x41};
    const TC_bytes bad = {broken, sizeof broken};
    if (TC_TLV_read(bad, TC_TLV_DER, &limits, &outer) != TC_TLV_OK ||
        TC_TLV_read_tree(bad, TC_TLV_DER, &limits, frames, &tree) != TC_TLV_INVALID)
        return 1;
    puts("Tree check rejected a child that exceeds its parent.");

    const uint8_t indefinite[] = {0x30, 0x80, 4, 1, 0x41, 0, 0};
    const TC_bytes ber = {indefinite, sizeof indefinite};
    if (TC_TLV_read(ber, TC_TLV_BER, &limits, &outer) != TC_TLV_UNSUPPORTED ||
        TC_TLV_read_tree(ber, TC_TLV_BER, &limits, frames, &tree) != TC_TLV_OK ||
        !tree.header.indefinite || tree.value.length != 3 || tree.encoded.length != 7)
        return 1;
    puts("BER value uses 3 bytes. Its encoding uses 7.");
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
[DER values](/c/der/) for the next step.

## Bound the work

The example allows 64 input bytes, 32 bytes per value, eight elements
and four levels of constructed objects. Each open level needs a scratch
frame. A limit of zero permits zero of that resource. Treat
`TC_TLV_LIMIT` as a failed read.

Enable `TINY_CRYPTO_ENABLE_TLV` and `TINY_CRYPTO_TLV_ENABLE_BER`.
Use `all-enabled` for `TINY_CRYPTO_TLV_HEADER_PROFILES`,
`TINY_CRYPTO_TLV_READ_PROFILES` and `TINY_CRYPTO_TLV_TREE_PROFILES`
to build these readers.

## Encode an ISO 7816 data object

For tag `53` and value `01 02`, the encoded record is `53 02 01 02`.
The second byte counts only the value. Ask for the total size before
writing because the length field can grow as the value gets longer.
Keep the output separate from the tag and value.

```c
#include <tiny_crypto/tlv.h>
#include <string.h>

int main(void)
{
    const uint8_t field[] = {0x53}, data[] = {1, 2};
    const uint8_t expected[] = {0x53, 2, 1, 2};
    const TC_bytes tag = {field, sizeof field}, value = {data, sizeof data};
    uint8_t output[sizeof expected];
    size_t needed, written;
    if (TC_TLV_encoded_size(tag, value.length, TC_TLV_ISO7816, &needed) != TC_TLV_OK ||
        needed > sizeof output)
        return 1;
    if (TC_TLV_encode(tag, value, TC_TLV_ISO7816,
                      (TC_buffer){output, sizeof output}, &written) != TC_TLV_OK)
        return 2;
    return written != sizeof expected || memcmp(output, expected, written) != 0;
}
```

Enable `TINY_CRYPTO_TLV_ENCODE_PROFILES=iso7816` for this example.
Pass only the first `written` bytes to the next operation.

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

```c
#include <tiny_crypto/tlv.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    size_t begins, closes, used;
    uint8_t value[2];
    int overflow;
} Summary;

static void collect(void *context, const TC_TLV_event *event)
{
    Summary *s = context;
    if (event->kind == TC_TLV_BEGIN) {
        ++s->begins;
    } else if (event->kind == TC_TLV_CLOSE) {
        ++s->closes;
    } else if (event->bytes.length > sizeof s->value - s->used) {
        s->overflow = 1;
    } else if (event->bytes.length) {
        memcpy(s->value + s->used, event->bytes.data, event->bytes.length);
        s->used += event->bytes.length;
    }
}

static int complete(const Summary *s)
{
    return !s->overflow && s->begins == 3 && s->closes == 3 &&
           s->used == 2 && memcmp(s->value, "AB", 2) == 0;
}

int main(void)
{
    const uint8_t data[] = {0x30, 4, 4, 2, 0x41, 0x42, 5, 0};
    const TC_bytes input = {data, sizeof data};
    const TC_TLV_limits limits = {sizeof data, 4, 3, 1};
    TC_TLV_reader roots, children;
    TC_TLV_element item;
    if (TC_TLV_reader_init(&roots, input, TC_TLV_DER, &limits) != TC_TLV_OK ||
        TC_TLV_next(&roots, &item) != TC_TLV_OK || item.header.tag[0] != 0x30 ||
        TC_TLV_reader_child(&children, &roots, &item) != TC_TLV_OK ||
        TC_TLV_next(&children, &item) != TC_TLV_OK || item.header.tag[0] != 4 ||
        item.value.length != 2 || memcmp(item.value.data, "AB", 2) != 0 ||
        TC_TLV_next(&children, &item) != TC_TLV_END ||
        TC_TLV_next(&roots, &item) != TC_TLV_OK || item.header.tag[0] != 5 ||
        item.value.length || TC_TLV_next(&roots, &item) != TC_TLV_END)
        return 1;

    TC_TLV_frame frame;
    const TC_TLV_frames storage = {&frame, 1};
    Summary whole = {0}, split = {0};
    if (TC_TLV_walk(input, TC_TLV_DER, &limits, storage, collect, &whole) != TC_TLV_OK ||
        !complete(&whole))
        return 1;

    TC_TLV_stream stream;
    if (TC_TLV_stream_init(&stream, TC_TLV_DER, &limits, storage) != TC_TLV_OK)
        return 1;
    for (size_t i = 0; i < sizeof data; ++i) {
        const TC_bytes chunk = {data + i, 1};
        const TC_TLV_result status = TC_TLV_stream_feed(&stream, chunk, collect, &split);
        if (status != TC_TLV_OK && status != TC_TLV_MORE)
            return 1;
    }
    if (TC_TLV_stream_finish(&stream) != TC_TLV_OK || !complete(&split))
        return 1;

    const TC_bytes prefix = {data, sizeof data - 1};
    if (TC_TLV_stream_init(&stream, TC_TLV_DER, &limits, storage) != TC_TLV_OK ||
        TC_TLV_stream_feed(&stream, prefix, NULL, NULL) != TC_TLV_MORE ||
        TC_TLV_stream_finish(&stream) != TC_TLV_INVALID)
        return 1;
    puts("2 roots, 1 child, AB");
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
[DER guide](/c/der/) for checks on individual values.
