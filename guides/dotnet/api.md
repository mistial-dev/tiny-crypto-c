<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Spans and output buffers in OpenPhysical.TinyCryptoNet

The .NET API accepts `ReadOnlySpan<byte>` for input and `Span<byte>` for writable
storage. Pass a slice when the message occupies only part of a packet. The slice
avoids copying and makes the exact bytes to hash explicit.

## Hash a payload without its header

In the [.NET console project](/dotnet/examples/), this example takes the three
bytes following a two-byte header. It writes into a larger buffer and reads
only the returned length.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> packet = [0x01, 0x03, 0x61, 0x62, 0x63];
ReadOnlySpan<byte> payload = packet[2..];
Span<byte> destination = new byte[64];
int size = Digest.GetSize(DigestAlgorithm.Sha256);
if (size == 0)
    throw new NotSupportedException("Enable SHA-256.");
if (destination.Length < size)
    throw new ArgumentException("Digest buffer too small.");
int written = Digest.Compute(DigestAlgorithm.Sha256, payload, destination);
Console.WriteLine(Convert.ToHexString(destination[..written]));
```

## Check the slice and the result

The bytes `61 62 63` spell `abc`. Expect the same SHA-256 digest as in
[the two-chunk example](/dotnet/examples/#hash-two-chunks). If the values
differ, check whether you included either header byte.

Only the first 32 bytes hold the digest. The remaining 32 bytes start at
zero in this new array. Reused arrays may contain earlier data, so read
only `destination[..written]`. With a `Span<byte>`, this range refers to
the original storage. The same range on a `byte[]` copies the bytes.

A short destination causes `ArgumentException`. Check caller-controlled
lengths before allocating.

For multi-part inputs, [IncrementalDigest](/dotnet/examples/#hash-two-chunks)
holds state across calls. Dispose it with `using`. For sensitive output, use
`CryptographicOperations.ZeroMemory` in a `finally` block once the last consumer
has finished.
