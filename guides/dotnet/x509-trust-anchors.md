<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Configure X.509 trust anchors in .NET

`ValidationTrust` accepts three separate collections of DER records.
Anchors come from your trust policy. Candidates help build paths and verify
CRLs. A certificate received from the peer belongs among the candidates
unless your policy already trusts it independently.

## Inspect an RFC 5914 list

Run this example offline. Its placeholder key has an identifier but no
subject name, so it cannot end an X.509 path.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = Convert.FromHexString("3015A2133011300C300506032A03040303000102040101");
var limits = new ParseLimits(256, 256, 128, 16, 0);
var anchors = X509.ReadTrustAnchors(encoded, limits, 1);
var anchor = anchors[0];
if (anchors.Count != 1 || !anchor.X509Unusable || !anchor.Name.IsEmpty ||
    !anchor.KeyId.SequenceEqual(new byte[] { 1 }))
    throw new InvalidOperationException("Unexpected anchor record.");
bool rejectedEmpty = false;
try { _ = X509.ReadTrustAnchors(new byte[] { 0x30, 0 }, limits, 1); }
catch (ArgumentException) { rejectedEmpty = true; }
if (!rejectedEmpty) throw new InvalidOperationException("Accepted an empty list.");
Console.WriteLine("Trust anchor: key ID 01, missing path controls");
```

Only accept anchors after authenticating the list's source and applying
your own trust policy.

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

## Inspect an RFC 5914 trust anchor list

A DER `TrustAnchorList` can contain a certificate, its signed body
(`TBSCertificate`), or a `TrustAnchorInfo` record. The last form can
carry just a public key and its identifier. That can be enough to look
up a key, but an X.509 path also needs an anchor name.

Run this second example on its own. It reads one synthetic
`TrustAnchorInfo` with key ID `01` and a dummy two-byte public key.
The record omits `certPath`, the field that supplies the anchor name
and any constraints on paths below it.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = Convert.FromHexString("3015A2133011300C300506032A03040303000102040101");
var limits = new ParseLimits(256, 256, 128, 16, Work: 0);
var anchors = X509.ReadTrustAnchors(encoded, limits, maxAnchors: 1);
var anchor = anchors[0];
if (anchors.Count != 1 || !anchor.KeyId.SequenceEqual(new byte[] { 1 }) ||
    !anchor.Name.IsEmpty || !anchor.X509Unusable)
    throw new InvalidOperationException("Unexpected anchor fields.");

try
{
    X509.ReadTrustAnchors(Convert.FromHexString("3000"), limits, maxAnchors: 1);
    throw new InvalidOperationException("Accepted an empty anchor list.");
}
catch (ArgumentException)
{
    // The DER sequence must contain at least one anchor.
}

Console.WriteLine($"Trust anchor: key ID {Convert.ToHexString(anchor.KeyId)}, missing path controls");
```

`X509Unusable` tells you to exclude this record from X.509 path
validation. For a record with path controls, inspect `Names`,
`PolicySet`, `PolicyFlags` and `PathLength`. A path length of zero
allows no non-self-issued intermediates. A null value means that
the record specifies no such limit.

Set `maxAnchors` to the largest list you want to read. A larger list raises
`OverflowException` instead of returning a partial result. The parser
uses the size, element and depth limits and consumes no work units.
Keep the input unchanged while reading the borrowed fields.

Parsing leaves the configured trust set unchanged. Authenticate the
list's source and apply your trust policy before accepting any anchor.
The first example uses independently selected DER certificates.
