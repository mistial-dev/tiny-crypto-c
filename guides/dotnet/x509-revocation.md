<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Require revocation evidence in .NET

`RevocationPolicy.Required` is the default. A valid certificate chain with
missing revocation evidence fails this check. An application that needs a
diagnostic path report can request `WhenAvailable` and inspect
`RevocationChecked` independently.

## Distinguish missing evidence from a revoked certificate

The [console example](/dotnet/examples/) uses NIST PKITS certificates with
the CRLs deliberately omitted. The first call expects unavailable evidence.
The second shows the diagnostic result for exactly the same chain.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string folder = "tests/vectors/x509/nist/pkits";
byte[] Cert(string name) => File.ReadAllBytes($"{folder}/certs/{name}.crt");
byte[] root = Cert("TrustAnchorRootCertificate");
byte[] issuer = Cert("GoodCACert");
var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);
var trust = new ValidationTrust([root], [issuer, root]);
byte[] leaf = Cert("ValidCertificatePathTest1EE");
try
{
    Validation.ValidateCertificate(leaf, trust, at);
    throw new InvalidOperationException("Expected missing evidence.");
}
catch (ValidationException error) when (error.Status == HostConstants.Unavailable)
{
    Console.WriteLine("Revocation evidence unavailable");
}
var diagnostic = Validation.ValidateCertificate(
    leaf, trust, at, revocation: RevocationPolicy.WhenAvailable);
Console.WriteLine($"Complete coverage: {diagnostic.RevocationChecked}");
```

## Keep diagnostics out of authorization

The example prints `Complete coverage: False`. Keep the original rejection
for a decision that requires complete coverage. `WhenAvailable` still evaluates
the evidence you supply. Use `ValidationException.Status` to distinguish
three cases.

- `HostConstants.Revoked` means the certificate was revoked.
- `HostConstants.Unavailable` means the validator lacks required evidence.
- `HostConstants.Stale` means the evidence falls outside its validity window.

Supply [CRLs](/dotnet/x509-crl/) for the chain. For card certificates, the
[OCSP option](/dotnet/x509-ocsp/) can supply leaf status.
