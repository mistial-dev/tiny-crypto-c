<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode ISO 7816 TLV fields in .NET

Pass the complete encoded tag and the raw value to `Tlv.Encode`. The encoder
writes the tag, a definite length and the value into a separate destination.
`Tlv.GetEncodedSize` accounts for the length field changing width.

## Encode tag 53 and check length boundaries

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
catch (OverflowException)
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

An invalid tag or overlap raises `ArgumentException`. A short destination
or a profile limit raises `OverflowException`. A failure preserves the
destination, which may still hold a previous value. Enable the
[ISO 7816 encoder](/ffi/#definite-length-tlv-encoding) in the native profile.
