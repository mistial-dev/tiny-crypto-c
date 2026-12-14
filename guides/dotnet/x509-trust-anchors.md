<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Configure X.509 trust anchors in .NET

`ValidationTrust` accepts three separate collections of DER records.
Anchors come from your trust policy. Candidates help build paths and verify
CRLs. A certificate received from the peer belongs among the candidates
unless your policy already trusts it independently.

## Create an explicit trust set

Run this [console example](/dotnet/examples/) from the repository root.
The test trusts one NIST PKITS root. It also supplies that root as a
candidate because the root signs a CRL.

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
    Cert("ValidCertificatePathTest1EE"), trust, at);
if (report.AnchorIndex is not 0 || !report.RevocationChecked)
    throw new InvalidOperationException("Expected the configured root.");
```

## Manage the backing storage

`ValidationTrust` copies the lists of `ReadOnlyMemory<byte>` values. Each
value still points to its original array. Returning that array to a pool
would let a different request overwrite the certificate or CRL.
Keep those arrays stable for
the lifetime of the trust set. When rotating anchors, build a new set before
retiring the old one.

Provide 1 to 32 anchors, up to 128 candidates and up to 128 CRLs. An empty
anchor list or an excessive count raises `ArgumentOutOfRangeException`.
[Certificate path validation](/dotnet/x509-path/) reports which anchor
completed the path.
