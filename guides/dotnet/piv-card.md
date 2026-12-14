<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect PIV and TWIC card objects in .NET

The Cardholder Unique Identifier (CHUID) carries the card identifier and
expiration date. `Chuid.Read` parses the encoded card object and returns
views of the original buffer. Select the profile that matches the object you requested. For a PIV
CHUID, `ChuidProfile.Piv` applies the SP 800-73-5 layout.

## Read the identifier and expiration

This synthetic Cardholder Unique Identifier (CHUID) has a 25-byte
Federal Agency Smart Credential Number (FASC-N) in tag `30`, a 16-byte
card UUID in `34` and the expiration date in `35`. Its signature field
contains a single placeholder byte. The example shows why successfully
reading a date and authenticating it are separate steps.

```csharp
using System;
using System.Text;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = Convert.FromHexString(
    "533C3019D042185821422C108739CD896AD821084210842DE042114FEB3410" +
    "00000000000040008000000000000000350832303336303232393E0178FE00");
var value = Chuid.Read(encoded, ChuidProfile.Piv);
if (value.Fascn.Length != 25 || value.CardUuid.Length != 16 ||
    value.Signature.Length != 1 || !value.Expiration.SequenceEqual("20360229"u8))
    throw new InvalidOperationException("Unexpected CHUID fields.");
Console.WriteLine(Encoding.ASCII.GetString(value.Expiration));
```

Expect `20360229`, February 29, 2036. Keep the original bytes intact
for [signature verification](/dotnet/credential-validation/).

## Inspect the legacy test card

The [example project](/dotnet/examples/) reads a local PIV fixture from the
source checkout. This fixture contains a legacy authentication key map
(tag `3D`), so it uses the SP 800-73-4 profile. The program checks the
encoded FASC-N without printing any cardholder data.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = File.ReadAllBytes(
    "tests/vectors/twic/synthetic/nexgen/piv-signed-chuid.bin");
var chuid = Chuid.Read(encoded, ChuidProfile.PivSp800_73_4);
if (chuid.CardUuid.Length != 16 || chuid.Signature.IsEmpty)
    throw new InvalidOperationException("Missing identifier or signature.");
if (!chuid.Fascn.IsEmpty)
    _ = Fascn.Read(chuid.Fascn);
Console.WriteLine($"Signature length: {chuid.Signature.Length} bytes");
```

## Handle the outer wrapper

The default `wrapped: true` expects tag `53`, its length and its value.
Use `wrapped: false`
when your transport has already removed it. Choose the mode from the transport
contract. An invalid layout raises `ArgumentException`.

`Chuid` is a `ref struct`. Read its spans before reusing the receive buffer.
[Verify the signature](/dotnet/validation/) before relying on the identifier
or expiration date. An object with a signature field can still be forged.

## Choose a catalog and inspect card metadata

A reader needs to know which data objects an application defines.
`PivCatalog` lists the tags, container IDs and read conditions for a
given application and card profile. It works offline. A catalog entry
describes what a card can hold. To learn what a particular card holds,
you need the response for that object.

For example, in all three catalogs below, tag `5F C1 02` identifies the
CHUID. Its container ID `3000` is what you look up in the Security
Object's mapping. Tag `DF C0 01` identifies an optional personal
information object in the TWIC NEXGEN catalog. The Legacy catalog has
no entry for it.

Run this separate [console program](/dotnet/examples/) with the full
native build. The loop finds the largest minimum capacity in each
catalog. This helps size a reusable buffer. Allow room for framing
and check the actual response length separately. For a specific
position, `piv[0]` is the Card Capability Container.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

var piv = new PivCatalog(PivApplication.Piv, CardProfile.Piv);
var legacy = new PivCatalog(PivApplication.Twic, CardProfile.TwicLegacy);
var nexgen = new PivCatalog(PivApplication.Twic, CardProfile.TwicNexgen);

foreach (var catalog in new[] { piv, legacy, nexgen })
{
    var chuid = catalog.Find([0x5f, 0xc1, 2]);
    if (chuid?.Container != 0x3000 || chuid.Kind != PivObjectKind.Chuid)
        throw new InvalidOperationException("Missing CHUID definition.");

    int capacity = 0;
    foreach (var entry in catalog)
        capacity = Math.Max(capacity, entry.MinimumCapacity);
    if (capacity < chuid.MinimumCapacity)
        throw new InvalidOperationException("Catalog is incomplete.");
}
if (piv.Count != 36 || piv[0].Kind != PivObjectKind.Ccc ||
    legacy.Count != 5 || nexgen.Count != 12 ||
    legacy.Find([0xdf, 0xc0, 1]) != null ||
    nexgen.Find([0xdf, 0xc0, 1])?.Requirement != PivRequirement.Optional)
    throw new InvalidOperationException("Unexpected catalog profile.");

var ccc = PivCcc.Read(Convert.FromHexString(
    "F000F100F200F300F400F50110F600F700FA00FB00FC00FD00FE00"), wrapped: false);
if (ccc.DataModel != 0x10)
    throw new InvalidOperationException("Expected the PIV data model.");

byte[] encoded = Convert.FromHexString("5308C10102C20100FE00");
var history = PivKeyHistory.Read(encoded);
if (history.OnCard != 2 || history.OffCard != 0 || !history.Url.IsEmpty)
    throw new InvalidOperationException("Unexpected retired key counts.");

var group = PivBitGroup.Read(Convert.FromHexString("7F6103020100"));
if (group.Count != 0)
    throw new InvalidOperationException("Expected an empty template group.");

try
{
    PivKeyHistory.Read(Convert.FromHexString("5308C10102C20101FE00"));
    throw new InvalidOperationException("Accepted off-card history without a URL.");
}
catch (ArgumentException)
{
    Console.WriteLine($"{piv.Count} PIV, {legacy.Count} Legacy, {nexgen.Count} NEXGEN, {history.OnCard} on card");
}
```

Expect `36 PIV, 5 Legacy, 12 NEXGEN, 2 on card`. The last number counts
retired key management keys whose certificates are on the card.

- **Card Capability Container** starts at `F0` here because the reader
  has already removed the outer `53`. Field `F5` supplies the data model.
  Empty version fields produce `null`, distinct from an encoded zero.
- **Key History** includes its `53` wrapper. `C1` and `C2` give the
  on-card and off-card counts. The last test changes `C2` to one.
  An off-card certificate requires an `F3` URL, so the reader throws
  `ArgumentException` when that field is missing.
- **Biometric Information Template group** uses its own `7F61` tag.
  For a nonempty group, `group[0]` gives the first `7F60` value.
  Check that the Discovery Object indicates on-card comparison support.

These readers borrow the supplied bytes. Keep the input unchanged while
using their fields. Authenticate the objects with the
[Security Object](/dotnet/validation/) before acting on the metadata.

## Identify the application from the Discovery Object

Read the complete object starting at tag `7E`. The `4F` field holds the
application identifier (AID). Tag `5F 2F` holds the policy and preference
bytes. In the synthetic PIV example, those two bytes are `60 20`. Together
they indicate a preference for the global PIN.

The TWIC profile accepts an object from either application on a TWIC card.
Compare the returned AID with the expected application. The example also
removes the last byte to check that the reader rejects incomplete input.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] piv = Convert.FromHexString("7E124F0BA0000003080000100001005F2F026020");
byte[] twic = Convert.FromHexString("7E124F0BA0000003672000000101035F2F020000");

var first = PivDiscovery.Read(piv, PivObjectProfile.Piv);
if (!first.Aid.SequenceEqual(Convert.FromHexString("A000000308000010000100")) ||
    first.PreferredPin != PivPinReference.Global)
    throw new InvalidOperationException("Unexpected PIV application or preference.");

var second = PivDiscovery.Read(twic, PivObjectProfile.Twic);
if (!second.Aid.SequenceEqual(Convert.FromHexString("A000000367200000010103")))
    throw new InvalidOperationException("Unexpected TWIC application.");

try
{
    PivDiscovery.Read(piv.AsSpan(0, piv.Length - 1), PivObjectProfile.Piv);
    throw new InvalidOperationException("Accepted a truncated Discovery Object.");
}
catch (ArgumentException)
{
    Console.WriteLine("Discovery: 2 application identifiers");
}
```

`PreferredPin` is nullable. A build without the reference selector returns
`null`. Zero is a real value, `PivPinReference.Global`. Authenticate the
object with the Security Object or secure messaging before relying on its
policy.

## Compare the printed date with the CHUID

These two examples both express September 10, 2026. PIV prints
`2026SEP10` and TWIC prints `10SEP2026`. Select the profile that supplied
the bytes. The PIV sample includes its `53` container. The TWIC sample
contains already decrypted fields, so pass `wrapped: false`.

The program uses synthetic values throughout. For a credential check,
verify the printed object's integrity against the Security Object first.
Use the eight expiration bytes from an authenticated CHUID for the
comparison.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] piv = Convert.FromHexString(
    "532901045445535402000409323032365345503130050131060F313233343536373839303132333435FE00");
byte[] twic = Convert.FromHexString(
    "01045445535402000409313053455032303236050831323334353637380608373039393132333407000800");
var first = PivPrinted.Read(piv, PivObjectProfile.Piv);
var second = PivPrinted.Read(twic, PivObjectProfile.Twic, wrapped: false);
if (!first.Name.SequenceEqual("TEST"u8) || !second.Name.SequenceEqual("TEST"u8) ||
    !first.EmployeeAffiliation.IsEmpty || !second.EmployeeAffiliation.IsEmpty ||
    first.HasOrganization1 || !second.HasOrganization1 || !second.Organization1.IsEmpty)
    throw new InvalidOperationException("Unexpected printed fields.");

var end = new DateTimeOffset(2026, 9, 10, 23, 59, 59, TimeSpan.Zero);
CheckDate(first, end);
CheckDate(second, end);
try
{
    PivPrinted.Read(twic, PivObjectProfile.Piv, wrapped: false);
    throw new InvalidOperationException("Accepted TWIC fields as PIV.");
}
catch (ArgumentException)
{
    Console.WriteLine("Printed: 2026-09-10, valid through 23:59:59 UTC");
}

static void CheckDate(PivPrinted printed, DateTimeOffset last)
{
    if (printed.Expiration != new DateOnly(2026, 9, 10) ||
        !printed.CheckExpiration("20260910"u8, last) ||
        printed.CheckExpiration("20260910"u8, last.AddSeconds(1)) ||
        printed.CheckExpiration("20260911"u8, last))
        throw new InvalidOperationException("Unexpected expiration result.");
}
```

The PIV sample omits the first organization line. The TWIC sample includes
an empty line. Both spans are empty, so use `HasOrganization1` to tell
them apart.

`CheckExpiration` accepts whole seconds and converts the instant to UTC.
It returns `false` for either a different CHUID date or an expired card.
A malformed date raises `ArgumentException`. For the complete trust
decision, follow the [credential validation guide](/dotnet/credential-validation/).

## Read a fingerprint template and two facial records

A biometric object stores a header, a record and a signature together in
the field tagged `BC`. Pass the **value** of that field to both CBEFF
readers. The first finds the boundaries. The second checks the header
and gives you the identifiers that tell you how to read the record.

Here the header declares a fingerprint template. Check that the record
is cleartext before passing just that slice to `PivFingerprint.Read`.
The two facial records are separate examples that already start at
the record boundary, marked by the letters `FAC`.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] bc = Convert.FromHexString(
    "030D0000002C0002001B02011418021D0C1E005A1418021D0C1E005A1418021D0C1E005A" +
    "00000880FE54455354000000000000000000000000000000000000000000000000000000" +
    "00000000000000000000000000000000464D520020323000002C00010002800101000100" +
    "00C500C5020002006401400A00145A5000000702640000007878");
byte[] pivBytes = Convert.FromHexString(
    "464143003031300000000032000100000024000000000000000000010000000000000100" +
    "01A50258010200000000FFD8FFD9");
byte[] twicBytes = Convert.FromHexString(
    "464143003031300000000032000100000024000000000000000000000000000000000000" +
    "01120258010200000000FFD8FFD9");

var block = PivCbeff.Read(bc);
var metadata = PivCbeffMetadata.Read(bc);
if (block.SignedContent.Length != 132 || block.Signature.Length != 2 ||
    !metadata.Creator.SequenceEqual("TEST"u8) || metadata.Quality != -2 ||
    metadata.Encrypted || metadata.IdentifyFormat() != PivCbeffFormat.FingerprintTemplate)
    throw new InvalidOperationException("Unexpected test header.");

var fingerprint = PivFingerprint.Read(block.Record);
if (fingerprint.ViewCount != 2 || fingerprint.Width != 256 || fingerprint.Height != 256)
    throw new InvalidOperationException("Unexpected fingerprint dimensions or view count.");

var piv = PivFace.Read(pivBytes, PivObjectProfile.Piv);
var twic = PivFace.Read(twicBytes, PivObjectProfile.Twic);
if (piv.ImageCount != 1 || twic.ImageCount != 1)
    throw new InvalidOperationException("Expected one image per facial record.");

var first = piv.GetImage(0);
var second = twic.GetImage(0);
if (first.Width != 421 || second.Width != 274)
    throw new InvalidOperationException("Unexpected image widths.");

ExpectRejection(() => PivFace.Read(twicBytes, PivObjectProfile.Piv));
ExpectRejection(() => PivCbeff.Read(bc.AsSpan(0, bc.Length - 1)));

Console.WriteLine($"Biometric records: {fingerprint.ViewCount} views, widths {first.Width} and {second.Width}");

static void ExpectRejection(Action read)
{
    try { read(); }
    catch (ArgumentException) { return; }
    throw new InvalidOperationException("Reader accepted an invalid sample.");
}
```

The signed portion covers the 88-byte header and the 44-byte template.
Removing the last byte leaves the signature shorter than the header
promises. The other rejection shows why the profile matters. PIV expects
a Full Frontal image at least 421 pixels wide. The TWIC sample declares
a 274-pixel Basic image. Choose the profile from the credential type
before parsing.

These synthetic records test structure only. The signature contains two
dummy bytes, and the image fields hold only JPEG markers. Keep the input
buffers unchanged while using the borrowed spans. Keep biometric data
and credential identifiers out of logs.

## Identify a certificate policy or card attribute

An object identifier (OID) names a field or a policy. To see why the
profile matters, look up the same content signing policy twice. The CIV
profile recognizes this CertiPath policy. The federal PIV profile
returns `Unknown`.

`PivOids.Identify` takes the contents of an OID. In the short DER example
below, `06` marks an object identifier and `08` gives its length. The
eight bytes that follow identify the Federal Agency Smart Credential
Number (FASC-N) attribute.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] policy = PivOids.CivContentSigningPolicy();
if (PivOids.Identify(policy, PivOidProfile.Civ) != PivOid.PolicyContentSigning ||
    PivOids.Identify(policy, PivOidProfile.Only) != PivOid.Unknown)
    throw new InvalidOperationException("Unexpected policy classification.");

byte[] wrapped = Convert.FromHexString("06086086480165030606");
ReadOnlySpan<byte> contents = Der.ReadOid(wrapped);
if (PivOids.Identify(contents, PivOidProfile.Only) != PivOid.Fascn ||
    PivOids.Identify(wrapped, PivOidProfile.Only) != PivOid.Unknown)
    throw new InvalidOperationException("Unexpected attribute classification.");

Console.WriteLine("OID: CIV content signing, PIV FASC-N, wrapped input unknown");
```

The [DER reader](/dotnet/der/) handles the tag and length, including
lengths that take several bytes. Keep the original encoding for
signature verification.

Choose the profile from your application's credential requirements.
Classification tells you what the identifier means. To rely on the
policy, validate the certificate chain and its policies. Content signing
also has a separate extended key usage, `PivOid.ContentSigning`.

## Read a certificate from a slot or a TWIC container

A certificate container starts with tag `53`. Inside it, tag `70` holds
the certificate bytes and tag `71` says whether they are compressed.
Use `Read` to inspect the stored fields. Use `Decode` to get a single
DER sequence ready for a certificate parser.

The two samples below carry the same five-byte sequence, `30 03 02 01 05`.
It holds the integer 5. This tiny teaching fixture lets you see exactly
how much room the decoder needs. A real X.509 certificate has many more
fields.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] slot = Convert.FromHexString("530F70053003020105710100720142FE00");
byte[] twic = Convert.FromHexString("531E70191F8B08000000000002FF33606662640500D5F1431F05000000710101");
byte[] expected = Convert.FromHexString("3003020105");
const nuint maxBytes = NativeConstants.PivCertificateRecommendedBytes;
nuint remaining = 100_000;
byte[] output = new byte[5];

var plain = PivCertificate.Read(slot, PivCertificateProfile.Slot, maxBytes);
if (plain.Compression != PivCertificateCompression.Plain ||
    !plain.Certificate.SequenceEqual(expected) || !plain.Mscuid.SequenceEqual(new byte[] { 0x42 }))
    throw new InvalidOperationException("Unexpected slot fields.");

var decoded = PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes, output, ref remaining);
if (decoded.Compression != PivCertificateCompression.Gzip ||
    !decoded.Certificate.SequenceEqual(plain.Certificate))
    throw new InvalidOperationException("Unexpected TWIC certificate.");

byte[] small = [1, 2, 3, 4];
remaining = 100_000;
try
{
    PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes, small, ref remaining);
    throw new InvalidOperationException("Expected the four-byte output to be too short.");
}
catch (OverflowException)
{
    if (small.AsSpan().IndexOfAnyExcept((byte)0) >= 0)
        throw new InvalidOperationException("Partial output remained after failure.");
}

Console.WriteLine($"Certificate: slot and TWIC agree, {decoded.Certificate.Length} DER bytes");
```

The 1,856-byte limit applies to the stored value of tag `70`. The TWIC
sample stores 25 compressed bytes and expands to five bytes. Set the
output length independently to bound decompression. The decoder also
deducts work from `remaining` and raises `OverflowException` when a
limit runs out.

Plain certificate bytes and optional fields borrow the input. The
decoded TWIC sequence borrows `output`. Keep both buffers unchanged
while using the views. `Compression` always describes the source.

The slot's optional `Mscuid` field lies outside the signed certificate.
A secure messaging signer container uses `PivCertificateProfile.SmSigner`
and can carry a separate `IntermediateCvc`. Validate each certificate
and its trust chain before relying on it. See [credential validation](/dotnet/credential-validation/).
