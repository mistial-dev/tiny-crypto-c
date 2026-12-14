<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a DER AlgorithmIdentifier in .NET

## Inspect the two results in .NET

The [.NET example](/dotnet/examples/) reads the first row into `first`
and the second into `second`. For each row, check `Oid` against the nine
bytes for SHA-256. An empty `Parameters` span means the sender left out
the field. When the field is present, `Der.ValidateNull` checks that its
two bytes really encode NULL.

The last part reads a separate integer. DER uses the high bit to indicate
the sign, so the positive number 128 needs a leading zero before `80`.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] sha256 = Convert.FromHexString("608648016503040201");
byte[] withNull = Convert.FromHexString("300D06096086480165030402010500");
byte[] without = Convert.FromHexString("300B0609608648016503040201");

var first = Der.ReadAlgorithmIdentifier(without);
if (!first.Oid.SequenceEqual(sha256) || !first.Parameters.IsEmpty)
    throw new InvalidOperationException("Expected SHA-256 without parameters.");

var second = Der.ReadAlgorithmIdentifier(withNull);
if (!second.Oid.SequenceEqual(sha256) || second.Parameters.Length != 2)
    throw new InvalidOperationException("Expected SHA-256 with parameters.");
Der.ValidateNull(second.Parameters);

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

The program prints `Truncated sequence rejected.` because the call to
`AsSpan` hides the last byte. The reader sees 12 bytes where the sequence
promises 13. The next line, `80`, is the hexadecimal value of 128.

## Choose the right slice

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
