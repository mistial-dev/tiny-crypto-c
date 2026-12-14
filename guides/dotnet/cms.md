<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the content of a CMS message in .NET

A Cryptographic Message Syntax (CMS) `SignedData` message can carry both
a document and a signer's description of it. In this example the document
is just three bytes, `abc`. The signer's attributes say what kind of data
to expect and give its SHA-256 digest. Change the last byte to `d` and
the comparison should fail.

The example uses a synthetic message with a one-byte placeholder signature.
A digest match tells you the document agrees with the attributes. Someone
could replace both. Verify the signature and establish trust in the signer
before accepting the document.

## Read the signer and check the attached content

The 176-byte sample contains the entire `ContentInfo` wrapper. This example
requires one signer, attached content of type `id-data` and SHA-256. The
expected type comes from those requirements. Its nine bytes encode the
identifier `1.2.840.113549.1.7.1` without the tag and length.

Run this as a standalone program in the [full .NET example project](/dotnet/examples/).

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

var limits = new ParseLimits(512, 512, 64, 16, 100_000);
byte[] expected = Convert.FromHexString("2a864886f70d010701");
byte[] encoded = Convert.FromHexString(
    "3081ad06092a864886f70d010702a0819f30819c020103310d300b0609608648" +
    "016503040201301206092a864886f70d010701a0050403616263317430720201" +
    "03800141300b0609608648016503040201a04b301806092a864886f70d010903" +
    "310b06092a864886f70d010701302f06092a864886f70d01090431220420ba78" +
    "16bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad300d" +
    "06092a864886f70d0101010500040178");

var message = CmsSignedData.Read(encoded, limits);
if (!message.HasContent || !message.ContentType.SequenceEqual(expected))
    throw new InvalidOperationException("Expected attached id-data.");
var members = CmsSigners.Read(message.Signers, limits, 1);
if (members.Count != 1)
    throw new InvalidOperationException("Expected one signer.");

byte[] output = new byte[CmsContent.MaxDigest];
foreach (var member in members)
{
    var signer = CmsSignerInfo.Read(member.Encoded, limits);
    var algorithm = message.CheckDigestAlgorithm(signer.DigestAlgorithm, limits);
    if (algorithm != DigestAlgorithm.Sha256 || signer.SignedAttributes.IsEmpty)
        throw new InvalidOperationException("Expected SHA-256 and signed attributes.");
    var attributes = CmsSignedAttributes.Read(signer.SignedAttributes, limits,
        CmsAttributeEncoding.Der, CmsAttributeOids.Cms, CmsOtherAttributes.Reject);

    int length = CmsContent.ComputeDigest(message.Content, algorithm, limits, output);
    if (!attributes.CheckContentDigest(expected, algorithm, output.AsSpan(0, length), limits.Work))
        throw new InvalidOperationException("Digest mismatch.");
    byte[] changed = Convert.FromHexString("0403616264");
    length = CmsContent.ComputeDigest(changed, algorithm, limits, output);
    if (attributes.CheckContentDigest(expected, algorithm, output.AsSpan(0, length), limits.Work))
        throw new InvalidOperationException("Accepted changed content.");
}
Console.WriteLine("CMS: 1 signer, SHA-256 matches abc, changed content rejected");
```

Expect `CMS: 1 signer, SHA-256 matches abc, changed content rejected`.

## Follow the bytes through the checks

`CmsSigners.Read` accepts a maximum signer count. The explicit count
check also catches an empty set. The signer views borrow the input array.
Keep the array unchanged while you use them. `CmsSignerInfo.Read` shows
how to parse an isolated signer. You can use `member` directly when
iterating a parsed set.

`ComputeDigest` returns the number of bytes written. Slice the output
to that length before comparing, especially when reusing a buffer large
enough for several algorithms. Each call has its own limits. A completed
comparison returns a boolean. A parsing or budget error throws.

The message lists its digest algorithms in a set. The signer also names
a digest algorithm. Check that the signer's choice appears in the set,
then require SHA-256 for this example. The membership check alone would
allow a different listed algorithm.

The attached value is `04 03 61 62 63`. The first byte identifies an
OCTET STRING and the second gives its length. Pass all five bytes to the
CMS digest helper. It hashes just `61 62 63`. The second pass supplies
`04 03 61 62 64` while keeping the original attributes. That comparison
must finish successfully and report a mismatch.

When signed attributes are present, the signature covers their encoded
set. The digest you just calculated covers the document. Keep the
original attribute bytes for the signature check. Re-encoding the
attributes could change what the verifier sees.

A detached message omits the OCTET STRING. An attached empty document
contains `04 00`. For detached input, obtain the original document from
its external source. See [signature and trust checks](/dotnet/validation/).

## Validate a PIV Security Object

`Validation.ValidateCms` verifies the selected signer and its certificate path
against your trust inputs. In Cryptographic Message Syntax (CMS), the
content type identifies the format of the signed data. Supply its object
identifier (OID) as bytes. For the example below, the DER encoding is
`06 05 2B 1B 01 01 01`. Remove the tag `06` and length `05` before calling.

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
