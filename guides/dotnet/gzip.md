<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Decode bounded GZIP members in .NET

Use `Gzip.Decode` to unpack a complete compressed object into a caller-owned
span. Choose an output limit from the object format and a work limit from
your application's resource budget. The native decoder uses the destination
to retrieve earlier bytes when the compressed data refers back to them.
It keeps scratch space on the native stack.

## Decode two members with one allowance

Use [the .NET example project](/dotnet/examples/) or enable
`TINY_CRYPTO_ENABLE_GZIP` in your native FFI build. Each test member expands
to the three bytes `abc`. The first call checks the combined length and the
unused tail. The second corrupts the last member's CRC and verifies that
the entire destination gets cleared, including the first member's output.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] member = Convert.FromHexString("1F8B08000000000002FF4B4C4A0600C241243503000000");
byte[] encoded = [.. member, .. member];
Span<byte> output = new byte[7];
output.Fill(0xA5);
nuint remaining = 100_000;
int written = Gzip.Decode(encoded, output, ref remaining);
if (!output[..written].SequenceEqual("abcabc"u8) || output[6] != 0xA5)
    throw new InvalidOperationException("Wrong decoded data.");
Console.WriteLine($"Decoded {written} bytes with {remaining} work units left.");

encoded[^8] ^= 1;
try
{
    Gzip.Decode(encoded, output, ref remaining);
    throw new InvalidOperationException("Invalid CRC accepted.");
}
catch (ArgumentException)
{
    if (output.IndexOfAnyExcept((byte)0) >= 0)
        throw new InvalidOperationException("Partial output survived.");
}
```

The first call returns six bytes. The seventh still holds `A5`. The second
call flips one bit eight bytes from the end, where the final checksum
starts. Even the first three bytes disappear on failure, so wait for the
whole call to succeed before consuming any output.

## Bound the whole input

`remaining` is a native-sized unsigned integer passed by reference. It
retains the unspent allowance after success or rejection. The decoder
charges for input, Huffman tables, expansion and checksums. Reuse the
counter to cap a batch. Set a new allowance for an independent request.

`Gzip.CodeBits`, `LiteralCodes` and `DistanceCodes` describe the DEFLATE
tables. The destination length sets the output cap for all members together.
The size in the last trailer describes a single member and comes from the
sender. Keep your local limit independent of it.

## Handle rejected input

- `OverflowException` signals insufficient work or output space. A failure
  can leave some work unspent when the next step costs more than remains.
- `ArgumentException` covers malformed members, truncation, checksum or
  size mismatches, trailing data and overlapping storage.
- `NotSupportedException` indicates a disabled decoder or a compression
  method other than DEFLATE.

A decoding failure clears the full output span. Invalid arguments such as
overlap and a disabled decoder leave it unchanged. A valid empty member
can decode into an empty span. An empty input contains no member and fails.
Use only `output[..written]` from a successful call. For a compressed
certificate, [verify its trust path](/dotnet/x509-path/) after decoding.
