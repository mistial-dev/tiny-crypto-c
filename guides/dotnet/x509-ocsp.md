<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a card certificate with OCSP in .NET

An Online Certificate Status Protocol (OCSP) response carries a signed
status for a certificate. Pass the response for the card certificate
(the leaf) to `Validation.ValidateCardCertificate`. Supply separate evidence
for the certificate authority (CA) that issued it.
Set a bound on the response search with `maxResponses`.

## Combine leaf OCSP with an issuer CRL

Run this [console example](/dotnet/examples/) from the source root. The
synthetic fixture supplies a good response for the card and a root CRL for
the issuer. It requires no network access.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

byte[] Read(string file) =>
    File.ReadAllBytes(Path.Combine("tests/vectors/twic/synthetic/nexgen", file));
var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
byte[] root = Read("root.der");
var trust = new ValidationTrust([root], [Read("issuer.der"), root],
                                [Read("root-crl.der")]);
byte[] leaf = Read("card.der");
byte[] response = Read("card-ocsp-good.der");
var result = Validation.ValidateCardCertificate(
    leaf, trust, at, CardProfile.TwicNexgen, CardKey.CardAuthentication,
    ocsp: response, maxResponses: 1);
if (!result.Validation.RevocationChecked)
    throw new InvalidOperationException("Incomplete revocation evidence.");
```

## Bound the response and signer search

The example uses a single response and the issuer's signing key. Set
`maxCertificates` for delegated responder candidates when required. Keep
the trust inputs and response stable through the call.

A supplied response participates in validation even if the trust inputs also
contain a CRL for the leaf. Replace the response with
`card-ocsp-revoked.der` to exercise rejection. A revoked result raises
`ValidationException` with status `HostConstants.Revoked`. Keep the same
[evidence policy](/dotnet/x509-revocation/) for both runs.
