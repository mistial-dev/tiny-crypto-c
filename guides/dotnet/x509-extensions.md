<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read X.509 certificate extensions in .NET

A certificate extension can tell you whether a key may sign certificates,
which applications may use it, or which names a certificate authority
(CA) can certify. Start by identifying the extension. Then pass the DER
bytes **inside** its `extnValue` OCTET STRING to the corresponding reader.
If you already have those bytes, keep their inner tag and length.

For example, the subject key identifier below is encoded as `04 03 AA BB CC`.
The `04` marks the inner OCTET STRING and `03` gives its length. The
reader returns just `AA BB CC`.

## Compare the fields of seven extensions

Run this [console program](/dotnet/examples/) with the full library.
Each hex string is a separate synthetic extension value. The examples
represent different certificates and uses.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

static byte[] Hex(string value) => Convert.FromHexString(value);
var limits = new ParseLimits(MaxInput: 128, MaxValue: 128, MaxElements: 32, MaxDepth: 4, Work: 0);

var ca = X509.ReadBasicConstraints(Hex("30060101FF020100"), limits);
var leaf = X509.ReadBasicConstraints(Hex("3000"), limits);
if (!ca.IsCertificateAuthority || ca.PathLength != 0 ||
    leaf.IsCertificateAuthority || leaf.PathLength is not null)
    throw new InvalidOperationException("Expected a CA with a zero limit and a leaf with no limit field.");

var usage = X509.ReadKeyUsage(Hex("03020106"), limits);
if (usage != (CertificateKeyUsage.CertificateSign | CertificateKeyUsage.CrlSign))
    throw new InvalidOperationException("Expected certificate and CRL signing.");

var subject = X509.ReadSubjectKeyIdentifier(Hex("0403AABBCC"), limits);
var authority = X509.ReadAuthorityKeyIdentifier(Hex("30058003AABBCC"), limits);
if (!authority.HasKeyIdentifier || !subject.SequenceEqual(authority.KeyIdentifier))
    throw new InvalidOperationException("Issuer key identifiers differ.");

var purposes = X509.ReadExtendedKeyUsage(Hex("300F06082B0601050507030106032A0304"), limits);
if (purposes.Count != 2 || !purposes[0].SequenceEqual(Hex("2B06010505070301")) ||
    !purposes[1].SequenceEqual(Hex("2A0304")))
    throw new InvalidOperationException("Unexpected key purpose identifiers.");

var names = X509.ReadNameConstraints(Hex("300FA00D300B82092E746573742E6F7267"), limits);
if (!names.Permitted.SequenceEqual(Hex("300B82092E746573742E6F7267")) || !names.Excluded.IsEmpty)
    throw new InvalidOperationException("Unexpected name subtrees.");

var policy = X509.ReadPolicyConstraints(Hex("3003800100"), limits);
if (policy.RequireExplicitPolicy != 0 || policy.InhibitPolicyMapping is not null)
    throw new InvalidOperationException("Expected only an explicit policy requirement.");

try
{
    X509.ReadBasicConstraints(Hex("3003020100"), limits);
    throw new InvalidOperationException("Accepted a path length without the CA flag.");
}
catch (ArgumentException)
{
    Console.WriteLine($"CA path {ca.PathLength}, usage {(ushort)usage}, {purposes.Count} purposes");
}
```

Expect `CA path 0, usage 96, 2 purposes`.

## Distinguish zero from an omitted field

The CA can issue an end-entity certificate directly. A path length of
zero allows no further non-self-issued intermediate CA below it.
The leaf omits the path length, so `PathLength` is `null`. The final
test supplies a path length without setting the CA flag, which raises
`ArgumentException`. See [RFC 5280 section 4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9).

Policy constraints also use nullable counts. Here
`RequireExplicitPolicy` is zero, so the explicit policy requirement
applies immediately. The extension supplies no counter for inhibiting
policy mapping.

## Use the results in context

- **Key usage** combines two flags, certificate signing (32) and
  certificate revocation list signing (64). **Extended key usage** lists
  purpose identifiers. The first is TLS server authentication. The second,
  `1.2.3.4`, illustrates an unfamiliar purpose. The reader preserves its
  OID bytes so the caller can apply its own policy.
- **Key identifiers** help select a candidate issuer. Compare the
  authority identifier on the certificate with the subject identifier
  on the candidate. Verify the signature and [validate the certificate
  path](/dotnet/x509-path/) before trusting that relationship.
- **Name constraints** return the original subtree encodings. Here
  `Permitted` contains one DNS subtree for `.test.org`. Use path
  validation to apply constraints to the certificates in a chain.

Keep the input unchanged while using borrowed identifiers or subtrees.
`MaxInput` and `MaxValue` count bytes. `MaxElements` and `MaxDepth`
bound parsing. The readers leave `Work` unused. Set `maxPurposes` on
`ReadExtendedKeyUsage` to cap the number of purposes. Exceeding a limit
raises `OverflowException`. An unavailable reader raises
`NotSupportedException`.
