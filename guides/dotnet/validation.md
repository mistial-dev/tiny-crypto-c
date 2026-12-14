<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a detached CHUID signature in .NET

A signed cardholder unique identifier (CHUID) carries its CMS signature
between two signed byte ranges. Preserve those ranges as received, including
the trailing field. Re-encoding the fields can change the signed input.

## Supply the detached ranges

Use the [full .NET example project](/dotnet/examples/) in the source checkout.
The synthetic TWIC file uses the PIV/TWIC attribute profile. Its signature
covers the prefix and suffix in that order. The signature itself sits
between them. Passing the whole record as detached content would include
the signature in the bytes being verified.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

byte[] Read(string file) =>
    File.ReadAllBytes(Path.Combine("tests/vectors/twic/synthetic/nexgen", file));
var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
byte[] root = Read("root.der");
byte[] signer = Read("signer.der");
var trust = new ValidationTrust([root], [signer, Read("issuer.der"), root],
                                [Read("root-crl.der"), Read("issuer-crl.der")]);
byte[] encoded = Read("signed-chuid.bin");
var chuid = Chuid.Read(encoded, ChuidProfile.TwicSigned);
ReadOnlyMemory<byte>[] content = [
    chuid.SignedPrefix.ToArray(),
    chuid.SignedSuffix.ToArray()
];
byte[] expectedType = Convert.FromHexString("6086480165030601");
var result = Validation.ValidateCms(
    chuid.Signature, expectedType, trust, at, detached: content,
    attributeOids: CmsAttributeOids.PivTwic);
if (!result.RevocationChecked)
    throw new InvalidOperationException("Incomplete revocation evidence.");
```

## Keep authentication and card policy separate

`ToArray` here makes two owned copies for `ReadOnlyMemory<byte>`. Applications
that retain the original array can supply memory slices over that stable
storage. The API accepts up to 128 detached segments. A changed byte or
wrong segment order invalidates the signature.

A valid signature establishes the origin of these bytes under the supplied
trust policy. Check the credential's expiration, [certificate identifiers](/dotnet/credential-validation/)
and any required live key proof before authorizing use.
