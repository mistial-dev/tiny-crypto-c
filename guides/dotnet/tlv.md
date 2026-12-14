<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode ISO 7816 TLV fields in .NET

Pass the complete encoded tag and the raw value to `Tlv.Encode`. The encoder
writes the tag, a definite length and the value into a separate destination.
`Tlv.GetEncodedSize` accounts for the length field changing width.

## Encode a two-byte tag

Run this in the [.NET example project](/dotnet/examples/). The sample value
contains two ASCII bytes and the tag occupies two bytes.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

const TlvProfile profile = TlvProfile.Iso7816;
ReadOnlySpan<byte> tag = [0x5F, 0x20];
ReadOnlySpan<byte> value = "AB"u8;
int size = Tlv.GetEncodedSize(profile, tag, value.Length);
byte[] encoded = new byte[size];
int written = Tlv.Encode(profile, tag, value, encoded);
Console.WriteLine(Convert.ToHexString(encoded.AsSpan(0, written)));
```

## Check the output

Expect `5F20024142`. The byte `02` is the value length. Keep both input spans
separate from the destination and use the same profile for sizing and encoding.

An invalid tag or overlap raises `ArgumentException`. A short destination
or a profile limit raises `OverflowException`. A failure preserves the
destination, which may still hold a previous value. Enable the
[ISO 7816 encoder](/ffi/#definite-length-tlv-encoding) in the native profile.
