<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Validate attached CMS content in .NET

`Validation.ValidateCms` verifies the selected signer and its certificate path
against your trust inputs. The expected content type is an OID value in bytes.
Pass only the value, omitting its DER tag and length.

## Verify a PIV Security Object

Run this in the [full .NET example project](/dotnet/examples/) from the
repository root. The synthetic PIV Security Object contains its signed content.
The example pins the test signer and selects the PIV/TWIC attribute identifiers.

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
byte[] encoded = Read("piv-security.bin");
var security = PivSecurity.Read(encoded);
byte[] expectedType = Convert.FromHexString("2B1B010101");
ValidationReport result = Validation.ValidateCms(
    security.Cms, expectedType, trust, at, signer: signer,
    attributeOids: CmsAttributeOids.PivTwic);
if (!result.RevocationChecked)
    throw new InvalidOperationException("Incomplete signer revocation coverage.");
```

## Choose a signer and content type

Use the type required by the protocol. Copying the received type into
`expectedType` would let the message choose its own interpretation.
`signerIndex` defaults to zero. A message with several signers needs an
explicit decision about which signatures your application requires.

The CMS report has a null `AnchorIndex`. A signature or trust rejection raises
`ValidationException`. For content transported outside the envelope, supply
the exact [detached byte ranges](/dotnet/validation/) in signed order.
