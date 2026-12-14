<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Inspect PIV and TWIC card objects in .NET

The Cardholder Unique Identifier (CHUID) carries the card identifier and
expiration date. `Chuid.Read` parses the encoded card object and returns
views of the original buffer. Select the profile that matches the object you requested. For a PIV
CHUID, `ChuidProfile.Piv` applies the SP 800-73-5 layout.

## Inspect a synthetic card object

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
