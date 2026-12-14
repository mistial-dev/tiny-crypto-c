<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Validate an X.509 certificate path in .NET

`Validation.ValidateCertificate` takes the leaf certificate, explicit trust
material and a whole-second `DateTimeOffset`. Set `keyUsage` to the operation
the application requires. An extended key usage goes in `purpose` as the
OID value bytes without the DER tag and length.

## Validate a signing certificate

The [console example](/dotnet/examples/) reads a valid NIST PKITS chain from
the source checkout. The leaf key can sign data. The issuer key can
sign certificates. The path
ends at the single trusted root, so the expected anchor index is zero.
The fixed time belongs to this test. Use a trusted
evaluation time for a real request.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string folder = "tests/vectors/x509/nist/pkits";
byte[] Cert(string name) => File.ReadAllBytes($"{folder}/certs/{name}.crt");
byte[] Crl(string name) => File.ReadAllBytes($"{folder}/crls/{name}.crl");
byte[] root = Cert("TrustAnchorRootCertificate");
byte[] issuer = Cert("GoodCACert");
var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);
var trust = new ValidationTrust([root], [issuer, root],
                                [Crl("TrustAnchorRootCRL"), Crl("GoodCACRL")]);
var report = Validation.ValidateCertificate(
    Cert("ValidCertificatePathTest1EE"), trust, at,
    keyUsage: CertificateKeyUsage.DigitalSignature);
if (report.AnchorIndex != 0 || !report.RevocationChecked)
    throw new InvalidOperationException("Unexpected path or incomplete evidence.");
Console.WriteLine($"Remaining work units: {report.RemainingWork}");
```

## Inspect the validation result

`AnchorIndex` is zero-based and refers to your [anchor list](/dotnet/x509-trust-anchors/).
`RemainingWork` reports unused work units. Exhausting the budget raises
`OverflowException`. A rejected path raises `ValidationException`.
Applications must handle both as failed checks.

Change the required usage to `CertificateKeyUsage.CertificateSign` to see
the end-entity certificate fail the CA usage requirement.
