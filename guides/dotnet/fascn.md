<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Decode and encode a FASC-N in .NET

A Federal Agency Smart Credential Number occupies 25 bytes. `Fascn.Read`
checks the delimiters, digits, parity and longitudinal redundancy check.
These checks catch errors in the encoded number. The nine numeric fields
in the result let you compare individual parts without decoding the bits
yourself.

## Round-trip a synthetic identifier

In the [.NET example project](/dotnet/examples/), encode the fields and
decode them again. The credential number is numeric, so formatting it for a
six-digit display requires an explicit width.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

var original = new Fascn(1, 2, 3, 4, 5, 9_999_999_999, 6, 7, 8);
byte[] encoded = new byte[Fascn.EncodedSize];
original.Write(encoded);
Fascn decoded = Fascn.Read(encoded);
if (decoded != original)
    throw new InvalidOperationException("FASC-N fields changed.");
Console.WriteLine(decoded.Credential.ToString("D6"));
```

## Keep the wire value

The example prints `000003`. Use the original 25 bytes for a [TWIC list
lookup](/dotnet/twic-ccl/). The default `ToString()` omits personal fields.
Avoid copying real identifiers into logs.

`Write` rejects invalid numeric fields and short destinations with
`ArgumentException` and leaves the output unchanged. A successful parse checks
the encoding. Authenticate [the signed CHUID](/dotnet/validation/) before
relying on the identifier.
