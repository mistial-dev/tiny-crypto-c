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

## Inspect a list and its extensions

A certificate revocation list (CRL) carries two different kinds of
numbers. The issuer numbers each list within its scope. Each revoked
entry gives the serial number of a certificate. In this synthetic
example, list 7 contains one entry for certificate serial 1.

Run this second program on its own. `X509.ReadCrl` reads the complete
list and checks the structure of the revoked entries. Pass the resulting
`Extensions` span to `X509.ReadCrlExtensions` for the list number and the
identifier of the key that the issuer claims to have used.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = Convert.FromHexString(
    "30753069020101300406022A03300C310A300806035504030C0141170D323630" +
    "3130313030303030305A170D3236303230313030303030305A30143012020101" +
    "170D3236303130313030303030305AA01C301A300A0603551D14040302010730" +
    "0C0603551D2304053003800142300406022A0303020007");
var limits = new ParseLimits(256, 256, 128, 16, 10_000);

var list = X509.ReadCrl(encoded, limits);
var issued = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
if (list.Version != 2 || list.ThisUpdate != issued ||
    list.NextUpdate != issued.AddMonths(1) || list.Revoked.IsEmpty)
    throw new InvalidOperationException("Unexpected list metadata.");

var fields = X509.ReadCrlExtensions(list.Extensions, limits with { Work = list.RemainingWork });
const uint required = NativeConstants.X509CrlExtNumber | NativeConstants.X509CrlExtAuthority;
if ((fields.Present & required) != required || !fields.UnknownCriticalOid.IsEmpty ||
    !fields.Number.SequenceEqual(new byte[] { 7 }) || !fields.Authority.HasKeyIdentifier ||
    !fields.Authority.KeyIdentifier.SequenceEqual(new byte[] { 0x42 }))
    throw new InvalidOperationException("Unexpected CRL extensions.");

try
{
    X509.ReadCrl(encoded.AsSpan(0, encoded.Length - 1), limits);
    throw new InvalidOperationException("Accepted a truncated list.");
}
catch (ArgumentException)
{
    // The encoded length includes the missing signature byte.
}

string keyId = Convert.ToHexString(fields.Authority.KeyIdentifier);
Console.WriteLine($"CRL: version {list.Version}, list {fields.Number[0]}, key ID {keyId}");
```

The program prints `CRL: version 2, list 7, key ID 42`. It checks that
the list number occupies one byte before indexing it. Real lists can
use several bytes. Read the entire INTEGER value in big-endian order.

Keep the original DER unchanged while using the borrowed spans.
`list.Tbs` holds the exact bytes covered by the signature. Passing
`list.RemainingWork` to the extension reader keeps both operations
within the same 10,000-unit budget. `fields.RemainingWork` reports
what is left after both reads. An insufficient budget raises
`OverflowException`. An omitted next update gives `null`. An absent
extensions sequence gives an empty span, which the extension reader
accepts.

The sample uses a placeholder signature and algorithm identifier.
A key ID helps find a candidate signer. To establish revocation status,
use the validation example above with authenticated issuer keys and
check scope and freshness. An unknown critical extension requires
handling before the list can support a decision.
