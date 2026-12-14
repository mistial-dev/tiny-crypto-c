<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode commands and read APDU responses in .NET

An application protocol data unit (APDU) is one command to a card or one
response from it. The command starts with four bytes for the class,
instruction and two parameters. Pass an `ApduCommandHeader` and a
`ReadOnlySpan<byte>` of data to `Apdu.CommandSize`. `Apdu.EncodeCommand` writes one command to a separate
`Span<byte>`. Send only the returned byte count when reusing a larger buffer.

## Check the wire format without a reader

Use the [full .NET example project](/dotnet/examples/). The first command
requests 256 bytes. The second preserves a proprietary class byte and
requests 65,536 bytes. The reply carries four data bytes followed by `9000`.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> data = [0x12, 0x34];
ApduCommandHeader header = new(0x00, 0xA4, 0x04, 0x00);
byte[] buffer = new byte[Apdu.CommandSize(header, data, ne: 256)];
int n = Apdu.EncodeCommand(header, data, buffer, ne: 256);
if (!buffer.AsSpan(0, n).SequenceEqual(Convert.FromHexString("00A4040002123400")))
    throw new InvalidOperationException("Unexpected short command.");

ApduCommandHeader custom = new(0x90, 0x01, 0x02, 0x03);
const ApduFormat format = ApduFormat.Extended;
const ApduKind kind = ApduKind.Proprietary;
buffer = new byte[Apdu.CommandSize(custom, data, 65536, format, kind)];
n = Apdu.EncodeCommand(custom, data, buffer, 65536, format, kind);
if (!buffer.AsSpan(0, n).SequenceEqual(Convert.FromHexString("9001020300000212340000")))
    throw new InvalidOperationException("Unexpected proprietary command.");

byte[] frame = Convert.FromHexString("DEADBEEF9000");
ReadOnlySpan<byte> payload = Apdu.ReadResponse(frame, out ushort sw);
if (Apdu.ClassifyStatus(sw) != ApduStatusClass.Success)
    throw new InvalidOperationException($"Card returned {sw:X4}.");
Console.WriteLine(Convert.ToHexString(payload)); // DEADBEEF

try
{
    Apdu.ReadResponse([0x01, 0x6A, 0x82], out _);
    throw new InvalidOperationException("Accepted data with a checking error.");
}
catch (ArgumentException)
{
    Console.WriteLine("Rejected malformed response.");
}
```

## Choose the header and length fields

`ne` is the expected payload length. The default `0` omits the response
length field (Le). In short form
`256` writes a single zero byte. Short commands carry up to 255 data bytes.
When the card supports extended lengths, `ApduFormat.Extended` allows up to
65,535 command bytes of data and 65,536 response bytes of data. The encoder
uses short fields when both lengths fit.

`ApduKind.Standard` accepts class bytes `00` through `0F` and reserves the
chaining bit for the channel. `ApduKind.Proprietary` preserves the full class
byte in the range `80` through `FF`. Use identical options for sizing and
encoding. Invalid lengths, overlapping spans and short output buffers raise
`ArgumentException`. An unsupported class or disabled operation raises
`NotSupportedException`.

## Handle the reply before reusing the receive buffer

`ReadResponse` returns a view into the original frame. Call `payload.ToArray()`
before reusing the buffer if the data must survive. A two-byte `6A82` response
parses successfully with an empty payload and `ApduStatusClass.Checking`.
A missing status byte, an invalid status word or data accompanying an
execution or checking error raises `ArgumentException`.

`ClassifyStatus` also accepts a raw `ushort`. It returns `Invalid` for
`6000`, `MoreData` for `61xx` and `WrongLe` for `6Cxx`. The caller handles
transport and decides how to continue the [exchange](/c/apdu/).
