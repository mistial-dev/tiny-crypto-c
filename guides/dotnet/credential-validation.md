<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Match a TWIC card certificate to its CHUID in .NET

`Validation.ValidateCardCertificate` applies certificate path and usage
checks for a particular credential profile and key reference. The result
includes identifiers borrowed from the original certificate.

## Compare the card identifiers

Run the following [console example](/dotnet/examples/) from the repository
root. It uses synthetic NEXGEN records. In a reader, first
[authenticate the CHUID](/dotnet/validation/) and retain the signed bytes.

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
byte[] certificate = Read("card.der");
var card = Validation.ValidateCardCertificate(
    certificate, trust, at, CardProfile.TwicNexgen, CardKey.CardAuthentication);
byte[] encoded = Read("signed-chuid.bin");
var chuid = Chuid.Read(encoded, ChuidProfile.TwicSigned);
if (!card.Validation.RevocationChecked || card.Fascn.IsEmpty ||
    !card.Fascn.SequenceEqual(chuid.Fascn) ||
    !TwicUuid.Matches(chuid.CardUuid, card.Fascn))
    throw new InvalidOperationException("Incomplete evidence or mismatched card identity.");
```

## Decide what remains to check

A rejected certificate raises `ValidationException`. Empty identifier spans
represent absent fields. Require the fields your profile needs before comparing
them, and keep the certificate and CHUID arrays unchanged while reading them.

Compare all 25 bytes of the Federal Agency Smart Credential Number
(FASC-N) first. The NEXGEN UUID repeats only its agency, system and
credential numbers. Matching those three fields leaves the other six
unchecked. A live reader still needs proof that
the card holds the corresponding private key and any applicable
[canceled card list check](/dotnet/twic-ccl/).
