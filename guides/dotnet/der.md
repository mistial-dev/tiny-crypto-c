<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a DER AlgorithmIdentifier in .NET

A DER AlgorithmIdentifier contains an object identifier and optional
parameters. Use `Der.ReadAlgorithmIdentifier` to inspect both fields without
copying the input.

## Check SHA-256 and its parameter encoding

The object identifier for SHA-256, `2.16.840.1.101.3.4.2.1`, occupies nine
content bytes. The first sequence below includes an explicit NULL parameter.
The second omits the parameters. `Der.ReadAlgorithmIdentifier` exposes the
difference so you can enforce the rule for the enclosing protocol.

This [.NET example](/dotnet/examples/) also reads the integer 128. DER encodes it with a leading
zero so the high bit of `80` does not make the integer negative.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] sha256 = Convert.FromHexString("608648016503040201");
byte[] withNull = Convert.FromHexString("300D06096086480165030402010500");
byte[] without = Convert.FromHexString("300B0609608648016503040201");

var first = Der.ReadAlgorithmIdentifier(withNull);
if (!first.Oid.SequenceEqual(sha256) || first.Parameters.Length != 2)
    throw new InvalidOperationException("Expected SHA-256 with parameters.");
Der.ValidateNull(first.Parameters);

var second = Der.ReadAlgorithmIdentifier(without);
if (!second.Oid.SequenceEqual(sha256) || !second.Parameters.IsEmpty)
    throw new InvalidOperationException("Expected SHA-256 without parameters.");

try
{
    Der.ReadAlgorithmIdentifier(withNull.AsSpan(0, withNull.Length - 1));
    throw new InvalidOperationException("Truncated sequence accepted.");
}
catch (ArgumentException)
{
    Console.WriteLine("Truncated sequence rejected.");
}

ReadOnlySpan<byte> encoded = [0x02, 0x02, 0x00, 0x80];
var integer = Der.ReadInteger(encoded);
ReadOnlySpan<byte> magnitude = Der.ReadPositiveInteger(encoded);
if (integer.IsNegative || integer.TwosComplement.Length != 2 ||
    magnitude.Length != 1 || Der.ReadUInt32Contents(integer.TwosComplement) != 128)
    throw new InvalidOperationException("Unexpected INTEGER encoding.");
Console.WriteLine(Convert.ToHexString(magnitude));
```

## Use the correct slices

`Oid` excludes the tag and length. `Parameters` includes both, so an
explicit NULL occupies two bytes (`05 00`). A successful parse establishes
the structure. Check the identifier and allowed parameter encodings before
selecting an algorithm.

`Der.ReadUInt32` consumes a complete encoded INTEGER.
`Der.ReadUInt32Contents` starts at its value. Passing a tag or length twice
can change the value or trigger a parse error.

## Preserve signed data

The magnitude prints as `80`. It borrows a slice of the original buffer.
Keep that buffer unchanged until you finish with the result. Preserve the
complete signed encoding when verifying signatures.

An invalid encoding raises `ArgumentException`.
The [DER reader reference](/ffi/#der-readers) lists the supported structures.
