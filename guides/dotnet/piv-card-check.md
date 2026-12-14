<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a PIV authentication certificate in .NET

`CardKey.PivAuthentication` selects slot 9A. Supply the 16-byte card GUID from
the CHUID in its original byte order. Converting it through a platform GUID
representation can reorder fields.

## Match slot 9A to the identifier on the card

This [console example](/dotnet/examples/) uses the PIV authentication
certificate and CHUID from the synthetic TWIC fixture. It explicitly selects
the TWIC reader policy for this PIV application. The example assumes an
[authenticated CHUID](/dotnet/validation/).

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
byte[] certificate = Read("piv-auth.der");
var card = Validation.ValidateCardCertificate(
    certificate, trust, at, CardProfile.Piv, CardKey.PivAuthentication,
    cardGuid: chuid.CardUuid, twicReaderPolicy: true);
if (!card.Validation.RevocationChecked)
    throw new InvalidOperationException("Incomplete revocation evidence.");
```

## Match the key reference to the operation

Use the default reader policy for an ordinary PIV deployment. Slot 9A
requires an empty `purpose` argument. A GUID of the wrong size raises
`ArgumentException`. A rejected chain or identity raises `ValidationException`.

Slot 9E uses [card authentication rules](/dotnet/credential-validation/).
Both checks operate on retained certificate bytes. A live proof of possession
requires a fresh challenge and a separate exchange with the card.
