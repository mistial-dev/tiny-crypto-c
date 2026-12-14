<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a PIV CHUID in .NET

The Cardholder Unique Identifier (CHUID) carries the card identifier and
expiration date. `Chuid.Read` parses the encoded card object and returns
views of the original buffer. Select the profile that matches the object you requested. For a PIV
CHUID, `ChuidProfile.Piv` applies the SP 800-73-5 layout.

## Inspect a synthetic card object

The [example project](/dotnet/examples/) reads a local PIV fixture from the
source checkout. This fixture contains a legacy authentication key map
(tag `3D`), so it uses the SP 800-73-4 profile. The program checks the
encoded FASC-N without printing any cardholder data.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = File.ReadAllBytes(
    "tests/vectors/twic/synthetic/nexgen/piv-signed-chuid.bin");
var chuid = Chuid.Read(encoded, ChuidProfile.PivSp800_73_4);
if (chuid.CardUuid.Length != 16 || chuid.Signature.IsEmpty)
    throw new InvalidOperationException("Missing identifier or signature.");
if (!chuid.Fascn.IsEmpty)
    _ = Fascn.Read(chuid.Fascn);
Console.WriteLine($"Signature length: {chuid.Signature.Length} bytes");
```

## Handle the outer wrapper

The default `wrapped: true` expects tag `53`, its length and its value.
Use `wrapped: false`
when your transport has already removed it. Choose the mode from the transport
contract. An invalid layout raises `ArgumentException`.

`Chuid` is a `ref struct`. Read its spans before reusing the receive buffer.
[Verify the signature](/dotnet/validation/) before relying on the identifier
or expiration date. An object with a signature field can still be forged.
