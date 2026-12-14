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

## Follow a name, an extension and a policy through their layers

A certificate name contains a sequence of relative distinguished names
(RDNs). Each RDN groups one or more attributes in a SET. Start with
`ReadRdns` and pass one result directly to `ReadAttributes`. The first
reader has already removed the SET tag and length. The attribute still
includes the type of its value, so you can distinguish a UTF8String from
another string encoding.

For certificate extensions the next step depends on the identifier.
In this example, OID `2.5.29.19` identifies basic constraints, so
`ReadBasicConstraints` can decode the extension's `Value`. A critical
extension requires the validator to understand and apply its rules.

Run this separate program with the same [project](/dotnet/examples/).
Each list uses its own synthetic input and parsing budget.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

static byte[] Hex(string value) => Convert.FromHexString(value);
var limits = new ParseLimits(MaxInput: 128, MaxValue: 128, MaxElements: 32, MaxDepth: 8, Work: 0);

var rdns = X509.ReadRdns(Hex("300C310A300806035504030C0141"), limits);
if (rdns.Count != 1)
    throw new InvalidOperationException("Expected one relative distinguished name.");
var attributes = X509.ReadAttributes(rdns[0], limits);
if (attributes.Count != 1 || !attributes[0].Oid.SequenceEqual(Hex("550403")) ||
    !attributes[0].Value.SequenceEqual(Hex("0C0141")))
    throw new InvalidOperationException("Expected common name A encoded as UTF8String.");

var extensions = X509.ReadExtensions(Hex("3011300F0603551D130101FF040530030101FF"), limits);
if (extensions.Count != 1 || !extensions[0].Critical ||
    !extensions[0].Oid.SequenceEqual(Hex("551D13")) ||
    !X509.ReadBasicConstraints(extensions[0].Value, limits).IsCertificateAuthority)
    throw new InvalidOperationException("Expected a critical CA declaration.");

var policies = X509.ReadPolicies(Hex("300F300D06022A033007300506012A0500"), limits);
if (policies.Count != 1 || !policies[0].Oid.SequenceEqual(Hex("2A03")))
    throw new InvalidOperationException("Expected policy 1.2.3.");
var qualifiers = X509.ReadPolicyQualifiers(policies[0].Qualifiers, limits);
if (qualifiers.Count != 1 || !qualifiers[0].Oid.SequenceEqual(Hex("2A")) ||
    !qualifiers[0].Value.SequenceEqual(Hex("0500")))
    throw new InvalidOperationException("Expected a qualifier with a DER NULL value.");
var mappings = X509.ReadPolicyMappings(Hex("300A300806022A0306022A04"), limits);
if (mappings.Count != 1 || !mappings[0].IssuerPolicy.SequenceEqual(policies[0].Oid) ||
    !mappings[0].SubjectPolicy.SequenceEqual(Hex("2A04")))
    throw new InvalidOperationException("Expected the mapping from 1.2.3 to 1.2.4.");

var names = X509.ReadGeneralNames(Hex("30088206612E74657374"), limits);
var bare = X509.ReadGeneralNamesContents(Hex("8206612E74657374"), limits);
if (names.Count != 1 || bare.Count != 1 || names[0].Type != X509GeneralNameType.DnsName ||
    !names[0].Value.SequenceEqual("a.test"u8) || !bare[0].Encoded.SequenceEqual(names[0].Encoded))
    throw new InvalidOperationException("Expected DNS name a.test.");
var subtrees = X509.ReadSubtrees(Hex("300B82092E746573742E6F7267"), limits);
if (subtrees.Count != 1 || subtrees[0].Base.Type != X509GeneralNameType.DnsName ||
    !subtrees[0].Base.Value.SequenceEqual(".test.org"u8) ||
    subtrees[0].Minimum != 0 || subtrees[0].Maximum is not null)
    throw new InvalidOperationException("Unexpected DNS subtree or distance.");

try
{
    X509.ReadPolicies(Hex("300C300406022A03300406022A03"), limits);
    throw new InvalidOperationException("Accepted a duplicate policy.");
}
catch (ArgumentException)
{
    Console.WriteLine($"CN A, critical CA, {policies.Count} policy, DNS a.test");
}
```

Expect `CN A, critical CA, 1 policy, DNS a.test`.

- **Policy qualifiers** retain their SEQUENCE wrapper. An absent list
  gives an empty span and `ReadPolicyQualifiers` returns zero items.
  A mapping describes the issuer policy first, then the subject policy.
- **General names** can arrive with the SEQUENCE wrapper, as in a
  subject alternative name, or as its contents, as in the issuer field
  of an authority key identifier. Choose the reader that matches the
  source. Both return the encoded name and its inner value.
- **Subtrees** take the contents of `Permitted` or `Excluded` from
  `ReadNameConstraints`. The DNS name and subtree here are separate
  examples. Use [path validation](/dotnet/x509-path/) to apply the
  constraints from a certificate chain.

Each reader checks the whole list before returning. The last example
repeats policy `1.2.3`, so the call throws `ArgumentException` even
though the first entry was valid. Use `maxItems` to bound storage.
If the list exceeds that count, the reader throws `OverflowException`.
Keep the original input unchanged while using the returned fields.
