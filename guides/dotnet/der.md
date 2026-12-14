<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read DER values in .NET

Choose a reader for the bytes you have. `Der.ReadUInt32` consumes a complete
encoded INTEGER. `Der.ReadUInt32Contents` starts at the value itself. Supplying
a tag or length twice can change the value or trigger a parse error.

## Inspect a positive INTEGER

This [.NET example](/dotnet/examples/) reads 128. DER encodes it with a leading
zero so the high bit of `80` does not make the integer negative.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> encoded = [0x02, 0x02, 0x00, 0x80];
var integer = Der.ReadInteger(encoded);
ReadOnlySpan<byte> magnitude = Der.ReadPositiveInteger(encoded);
if (integer.IsNegative || integer.TwosComplement.Length != 2 ||
    magnitude.Length != 1 || Der.ReadUInt32Contents(integer.TwosComplement) != 128)
    throw new InvalidOperationException("Unexpected INTEGER encoding.");
Console.WriteLine(Convert.ToHexString(magnitude));
```

## Preserve signed data

The magnitude prints as `80`. It borrows a slice of the original buffer.
Keep that buffer unchanged until you finish with the result. Preserve the
complete signed encoding when verifying signatures.

An invalid encoding raises `ArgumentException`. For an AlgorithmIdentifier,
use `Der.ReadAlgorithmIdentifier` and inspect both `Oid` and `Parameters`.
The [DER reader reference](/ffi/#der-readers) lists the supported structures.
