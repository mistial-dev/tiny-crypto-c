<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read and encode tag-length-value fields in .NET

A tag identifies a field, its length tells you how many bytes to read
and its value holds the data. A constructed field contains more fields.
Choose a reader based on how much of the message you have and whether
you need to check those nested boundaries.

## Read one object and find the next

Consider `30 03 04 01 41 05 00`. The first two bytes describe a sequence
with three bytes of content. Inside it, `04 01 41` is a one-byte octet
string containing the letter A. The final `05 00` is a separate NULL
object. Advance by the full encoded length of the sequence to reach it.

Run this as a standalone [console program](/dotnet/examples/) with
the full build. It uses DER for the first two objects, then reads a BER
sequence whose length is known only when the reader finds its end marker.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

var limits = new ParseLimits(MaxInput: 32, MaxValue: 16, MaxElements: 8, MaxDepth: 4, Work: 0);
const TlvProfile der = TlvProfile.Der;
ReadOnlySpan<byte> input = [0x30, 0x03, 0x04, 0x01, 0x41, 0x05, 0x00];
var header = Tlv.ReadHeader(der, input[..2], limits);
if (header.HeaderLength != 2 || header.ValueLength != 3 || !header.IsConstructed ||
    header.TagClass != TlvTagClass.Universal || header.Number != 16)
    throw new InvalidOperationException("Expected a sequence with three content bytes.");

var first = Tlv.Read(der, input, limits);
var tree = Tlv.ReadTree(der, input, limits);
if (!tree.Encoded.SequenceEqual(first.Encoded) || tree.Encoded.Length != 5)
    throw new InvalidOperationException("Unexpected sequence boundary.");
var child = Tlv.Read(der, tree.Value, limits);
if (child.Header.Number != 4 || !child.Value.SequenceEqual("A"u8))
    throw new InvalidOperationException("Unexpected sequence content.");

var next = Tlv.ReadTree(der, input[tree.Encoded.Length..], limits);
if (next.Header.Number != 5 || !next.Value.IsEmpty ||
    tree.Encoded.Length + next.Encoded.Length != input.Length)
    throw new InvalidOperationException("Expected a final NULL.");
Console.WriteLine($"First value {Convert.ToHexString(tree.Value)}, next tag {Convert.ToHexString(next.Header.Tag)}");

ReadOnlySpan<byte> malformed = [0x30, 0x03, 0x04, 0x02, 0x41];
if (Tlv.Read(der, malformed, limits).Value.Length != 3)
    throw new InvalidOperationException("Unexpected outer length.");
try
{
    Tlv.ReadTree(der, malformed, limits);
    throw new InvalidOperationException("Accepted a child that extends past its parent.");
}
catch (ArgumentException)
{
    Console.WriteLine("Rejected the oversized child.");
}

ReadOnlySpan<byte> indefinite = [0x30, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00];
var ber = Tlv.ReadTree(TlvProfile.Ber, indefinite, limits);
if (!ber.Header.IsIndefinite || ber.Header.ValueLength is not null ||
    !ber.Encoded.SequenceEqual(indefinite) || !ber.Value.SequenceEqual(tree.Value))
    throw new InvalidOperationException("Unexpected BER boundaries.");
Console.WriteLine($"BER value {ber.Value.Length} bytes, encoding {ber.Encoded.Length} bytes.");
```

## Decide what to check

`ReadHeader` works as soon as the tag and length arrive. The raw tag
`30` includes the constructed bit, so its decoded tag number is 16.
`Read` needs the entire definite-length object. It treats the contents
as opaque. Changing the child length from `01` to `02` leaves the outer
length intact, so only `ReadTree` catches the missing child byte.

For indefinite BER, `80` in the length field means the constructed value
ends at a matching `00 00`. Use `ReadTree`. The declared length is
`null`, the measured value spans three bytes and the full encoding
includes both end-marker bytes. Keep the input unchanged while using
any of the returned spans. For typed checks, see the [DER guide](/dotnet/der/).

The limits apply to each call. `ReadTree` counts the elements and
constructed levels within one object. The host supports up to 32
constructed levels. A `MaxDepth` of zero allows none. These readers ignore `Work`. A limit violation raises `OverflowException`, incomplete
or malformed framing raises `ArgumentException` and an unavailable
reader raises `NotSupportedException`.

## Find siblings and process a message in pieces

In `30 04 04 02 41 42 05 00`, the sequence contains one octet string
with the letters `AB`. A separate NULL follows the sequence. There are
two roots and three elements in total.

Use `Tlv.ReadElements` when you only need the roots. Give
`Tlv.ReadChildren` the entire encoded sequence so the reader can check
its boundary. Each cursor counts siblings independently and starts
checking when you advance it. Only root cursors can skip ISO padding.

Use `Tlv.Walk` to check all levels against one element and depth
budget. It calls the visitor at the start and end of each element and
passes primitive bytes in between. With `TlvStream`, those bytes can
arrive in pieces. The same visitor works for both readers.

Run this as a separate [.NET console program](/dotnet/examples/) with
the full library. The two-byte buffer holds the expected payload.
Returning `false` from the visitor rejects a message that would overfill it.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

const TlvProfile der = TlvProfile.Der;
var limits = new ParseLimits(MaxInput: 32, MaxValue: 16, MaxElements: 3, MaxDepth: 1, Work: 0);
byte[] input = Convert.FromHexString("3004040241420500");
int roots = 0, children = 0;
foreach (var root in Tlv.ReadElements(der, input, limits))
{
    roots++;
    if (!root.Header.IsConstructed) continue;
    foreach (var child in Tlv.ReadChildren(der, root.Encoded, limits))
    {
        if (child.Header.Number != 4 || !child.Value.SequenceEqual("AB"u8))
            throw new InvalidOperationException("Expected an octet string containing AB.");
        children++;
    }
}
if (roots != 2 || children != 1)
    throw new InvalidOperationException("Unexpected sibling count.");

byte[] value = new byte[2];
int begins = 0, closes = 0, used = 0;
bool Visit(TlvEvent item)
{
    switch (item.Kind)
    {
        case TlvEventKind.Begin:
            if (item.Depth == 1 && item.Header.Number != 4) return false;
            begins++;
            break;
        case TlvEventKind.Value:
            if (!item.Bytes.TryCopyTo(value.AsSpan(used))) return false;
            used += item.Bytes.Length;
            break;
        case TlvEventKind.Close:
            closes++;
            break;
    }
    return true;
}

void CheckResult()
{
    if (begins != 3 || closes != 3 || !value.AsSpan(0, used).SequenceEqual("AB"u8))
        throw new InvalidOperationException("Unexpected event sequence.");
}

Tlv.Walk(der, input, limits, Visit);
CheckResult();

begins = closes = used = 0;
using (var stream = new TlvStream(der, limits))
{
    for (int i = 0; i < input.Length; i++)
        stream.AppendData(input.AsSpan(i, 1), Visit);
    stream.Finish();
}
CheckResult();

using var partial = new TlvStream(der, limits);
partial.AppendData(input.AsSpan(0, input.Length - 1));
try
{
    partial.Finish();
    throw new InvalidOperationException("Accepted a truncated NULL header.");
}
catch (ArgumentException)
{
    Console.WriteLine("2 roots, 1 child, AB");
}
```

Expect `2 roots, 1 child, AB`. The final test leaves the tag `05`
without its length byte. `AppendData` consumes the whole chunk and
returns `false` while an element remains open. A `true` result means
the chunk ended at a root boundary. Call `Finish` once the transport
signals the end of the message.

Read `item.Header` only on `Begin`. `item.Offset` counts bytes from
the start of the message, even across chunks. Copy any bytes you need
before returning from the visitor. Keep the input stable and avoid
calling the stream inside its visitor. A rejected event raises
`InvalidOperationException`. Commit staged values only after the walk
or final check succeeds. Dispose the stream to wipe its workspace.

## Encode tag 53 and check length boundaries

Pass the complete encoded tag and the raw value to `Tlv.Encode`. The encoder
writes the tag, a definite length and the value into a separate destination.
`Tlv.GetEncodedSize` accounts for the length field changing width.

Run this in the [.NET example project](/dotnet/examples/). The first element
contains the bytes `01 02` under tag `53`. The second uses a two-byte tag.
The loop tests the transitions between short and long lengths.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

const TlvProfile profile = TlvProfile.Iso7816;
ReadOnlySpan<byte> tag = [0x53];
ReadOnlySpan<byte> value = [1, 2];
int size = Tlv.GetEncodedSize(profile, tag, value.Length);
byte[] encoded = new byte[size];
int written = Tlv.Encode(profile, tag, value, encoded);
ReadOnlySpan<byte> expected = [0x53, 0x02, 0x01, 0x02];
if (!encoded.AsSpan(0, written).SequenceEqual(expected))
    throw new InvalidOperationException("Unexpected tag 53 encoding.");
Console.WriteLine(Convert.ToHexString(encoded));

byte[] name = new byte[5];
if (Tlv.Encode(profile, [0x5F, 0x20], "AB"u8, name) != 5 ||
    Convert.ToHexString(name) != "5F20024142")
    throw new InvalidOperationException("Unexpected two-byte tag encoding.");

foreach (var (length, prefix) in new[] {
    (0, "5300"), (127, "537F"), (128, "538180"), (256, "53820100")
})
{
    int required = Tlv.GetEncodedSize(profile, tag, length);
    byte[] buffer = new byte[required];
    int count = Tlv.Encode(profile, tag, new byte[length], buffer);
    if (count != required || Convert.ToHexString(buffer, 0, count - length) != prefix)
        throw new InvalidOperationException($"Unexpected length encoding for {length}.");
}

try
{
    Tlv.Encode(profile, tag, value, encoded.AsSpan(0, size - 1));
    throw new InvalidOperationException("Short destination accepted.");
}
catch (ArgumentException)
{
    if (!encoded.AsSpan().SequenceEqual(expected))
        throw new InvalidOperationException("Failed operation changed the output.");
}
```

## Check the output

Expect `53020102`. The first `02` is the value length. Length 127 uses a
single byte (`7F`). Length 128 takes two (`81 80`) and 256 takes three
(`82 01 00`). The encoder treats the value as opaque bytes.

## Select a profile

Choose `TlvProfile.Der`, `Ber` or `Iso7816` to match the tag rules. The
ISO 7816 padding profiles emit the same element without inter-object padding.
An unavailable profile raises `NotSupportedException`.

Keep the tag and value separate from the destination. Pass the same
profile to both calls so the size calculation uses the encoder's tag rules.

An invalid tag, an overlap or a short destination raises
`ArgumentException`. A profile limit raises `OverflowException`. A failure preserves the
destination, which may still hold a previous value. Enable the
[ISO 7816 encoder](/ffi/#definite-length-tlv-encoding) in the native profile.
