<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Supply certificate revocation lists in .NET

Provide complete DER-encoded CRLs to `ValidationTrust`. Include certificates
that can verify the CRL signatures among the candidates, even when a signer
is also a trusted anchor. The anchor list controls trust independently.

## Check a revoked certificate

The [full .NET example](/dotnet/examples/) uses NIST PKITS test data at a
fixed evaluation time. One CRL covers the issuing CA and another covers the
leaf. The leaf in this test is revoked.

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
try
{
    Validation.ValidateCertificate(Cert("InvalidRevokedEETest3EE"), trust, at);
    throw new InvalidOperationException("Expected a revoked leaf.");
}
catch (ValidationException error) when (error.Status == HostConstants.Revoked)
{
    Console.WriteLine("Certificate revoked");
}
```

## Preserve the rejection reason

Expect `Certificate revoked`. The exception carries `HostConstants.Revoked`
(16). Unavailable or stale evidence produces a different status.
The catch filter handles only the expected test outcome, leaving
unrelated errors visible. See [revocation policy](/dotnet/x509-revocation/)
for incomplete evidence.

The default policy expects numbered CRLs. If a specific source requires ordering
unnumbered lists by `thisUpdate`, set `ValidationCompatibility.CrlThisUpdate`
on that call. Keep the default for sources with conforming CRL numbers.
