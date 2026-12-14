<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Update an X.509 trust store in .NET

Suppose a request starts checking a certificate just before an administrator
removes a trusted root. Which set of roots should the request use?
An `X509TrustStore` reader keeps the roots, candidate certificates and
revocation lists from the revision it acquired. New requests see the
replacement as soon as you publish it.

## Publish a root and then remove it

Run this [console example](/dotnet/examples/) from the source checkout.
It uses the same NIST PKITS test chain and evaluation time as the
[certificate path guide](/dotnet/x509-path/). The first reader can still
validate the test certificate after a second publication removes all roots.
The second reader sees an empty set.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string folder = "tests/vectors/x509/nist/pkits";
byte[] Cert(string name) => File.ReadAllBytes($"{folder}/certs/{name}.crt");
byte[] Crl(string name) => File.ReadAllBytes($"{folder}/crls/{name}.crl");
byte[] root = Cert("TrustAnchorRootCertificate");
var records = new ValidationTrust([root], [Cert("GoodCACert"), root],
    [Crl("TrustAnchorRootCRL"), Crl("GoodCACRL")]);

using var store = new X509TrustStore(slots: 2, bytesPerSlot: 16384);
using var initial = store.Prepare(records);
if (!initial.Publish(expectedRevision: 0))
    throw new InvalidOperationException("Another writer published first.");
using var original = store.Acquire() ?? throw new InvalidOperationException("Missing first revision.");

using var removal = store.Prepare(null);
if (!removal.Publish(original.Revision))
    throw new InvalidOperationException("Review the newer trust set before removing roots.");
using var current = store.Acquire() ?? throw new InvalidOperationException("Missing removal.");
if (current.Revision != 2 || current.CopyTrust() is not null)
    throw new InvalidOperationException("Expected an empty second revision.");

var trust = original.CopyTrust() ?? throw new InvalidOperationException("Missing original root.");
var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);
var report = Validation.ValidateCertificate(Cert("ValidCertificatePathTest1EE"), trust, at,
    keyUsage: CertificateKeyUsage.DigitalSignature);
if (report.AnchorIndex != 0 || !report.RevocationChecked)
    throw new InvalidOperationException("Expected the original root and complete revocation checks.");
Console.WriteLine($"Revision {original.Revision} validates the chain. Revision {current.Revision} has no roots.");
original.Dispose();
using var stale = store.Prepare(records);
if (stale.Publish(expectedRevision: 1))
    throw new InvalidOperationException("A stale writer restored trust.");
```

## Handle a competing update

`Prepare` copies the bytes into a free slot. Authorize the change and save
it to durable storage before publishing. A new store starts at revision zero.
Each successful publication increments the revision by one.

If another writer publishes first, `Publish` returns `false`. Read the current
revision and review the change again. Disposing an unpublished update
returns its slot to the store.

## Keep certificates or revocation lists without granting trust

A staging service can hold an issuer certificate while an administrator
reviews the root. Use `PrepareRecords` to publish the candidate by itself.
A reader can inspect the certificate with `CopyRecords()`. Its
`CopyTrust()` returns `null` until a publication includes an anchor.

This second program saves the candidate, replaces it with a certificate
revocation list (CRL) and publishes the saved records again. All three
revisions have zero trusted roots.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string folder = "tests/vectors/x509/nist/pkits";
byte[] issuer = File.ReadAllBytes($"{folder}/certs/GoodCACert.crt");
byte[] crl = File.ReadAllBytes($"{folder}/crls/GoodCACRL.crl");
using var store = new X509TrustStore(slots: 2, bytesPerSlot: 16384);
using var candidate = store.PrepareRecords(candidates: [issuer]);
if (!candidate.Publish(0))
    throw new InvalidOperationException("Concurrent publication.");

X509StoreRecords saved;
using (var first = store.Acquire() ?? throw new InvalidOperationException("Missing candidate."))
{
    saved = first.CopyRecords();
    if (first.CopyTrust() is not null || saved.AnchorCount != 0 || saved.CandidateCount != 1 ||
        !saved.CopyCandidate(0).AsSpan().SequenceEqual(issuer))
        throw new InvalidOperationException("Expected one untrusted issuer.");
}

using var evidence = store.PrepareRecords(crls: [crl]);
if (!evidence.Publish(1))
    throw new InvalidOperationException("Concurrent publication.");
using var second = store.Acquire() ?? throw new InvalidOperationException("Missing CRL.");
var lists = second.CopyRecords();
if (second.CopyTrust() is not null || lists.CrlCount != 1 || lists.CandidateCount != 0 ||
    !lists.CopyCrl(0).AsSpan().SequenceEqual(crl))
    throw new InvalidOperationException("Expected only the CRL.");

using var restore = store.PrepareRecords(saved);
if (!restore.Publish(second.Revision))
    throw new InvalidOperationException("Concurrent publication.");
using var third = store.Acquire() ?? throw new InvalidOperationException("Missing restored issuer.");
if (third.CopyTrust() is not null || !third.CopyRecords().CopyCandidate(0).AsSpan().SequenceEqual(issuer))
    throw new InvalidOperationException("Unexpected restored records.");
Console.WriteLine("Restored the issuer without granting trust.");
```

`CopyRecords()` caches one immutable snapshot per reader. `CopyAnchor(i)`,
`CopyCandidate(i)` and `CopyCrl(i)` each return a separate byte array.
Indexes start at zero. You can change those bytes without changing the
snapshot. Use `PrepareRecords()` with no arguments to clear all three lists.

## Decide when to release a reader

Before the first publication, `Acquire()` returns `null`. After a removal,
it returns a reader whose `CopyTrust()` returns `null`. Stop validation in
either case. If removal must take effect immediately, cancel outstanding
requests or revalidate them against the new revision.

`CopyTrust()` caches a managed copy that survives disposal. Release the reader as
soon as you have the copy. With two slots, an old reader and the current
publication occupy both slots. A third update must wait until the last
old reader releases its slot.

`Prepare` throws `OverflowException` when all slots are busy or the combined
DER bytes exceed the per-slot capacity. Count every record, including the
root twice here because it appears in two lists.
