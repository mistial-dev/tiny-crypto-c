<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read and verify TWIC credentials in .NET

A Transportation Worker Identification Credential (TWIC) carries several
identifiers. Use the signed cardholder unique identifier (CHUID) to check
the identity bound to a certificate. Use the complete 25-byte FASC-N for
cancellation lookup. A NEXGEN UUID encodes only the agency, system and
credential numbers, so a UUID match alone cannot establish a full match.

## Check a NEXGEN identifier against a signed record

Use the [full .NET example project](/dotnet/examples/) at the source root.
The synthetic card comes with a test root, signer and CRLs. The fixed date
belongs to the fixture. A deployed reader needs its own trust anchors,
trusted time and current revocation evidence.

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
byte[] encoded = Read("signed-chuid.bin");
var chuid = Chuid.Read(encoded, ChuidProfile.TwicSigned);
ReadOnlyMemory<byte>[] content = [
    chuid.SignedPrefix.ToArray(),
    chuid.SignedSuffix.ToArray()
];
byte[] expectedType = Convert.FromHexString("6086480165030601");
var result = Validation.ValidateCms(
    chuid.Signature, expectedType, trust, at, detached: content,
    attributeOids: CmsAttributeOids.PivTwic);
if (!result.RevocationChecked)
    throw new InvalidOperationException("Incomplete revocation evidence.");

byte[] certificate = Read("card.der");
var card = Validation.ValidateCardCertificate(
    certificate, trust, at, CardProfile.TwicNexgen, CardKey.CardAuthentication);
if (!card.Validation.RevocationChecked || card.Fascn.IsEmpty ||
    !card.Fascn.SequenceEqual(chuid.Fascn))
    throw new InvalidOperationException("Missing evidence or mismatched FASC-N.");

_ = Fascn.Read(chuid.Fascn);
ulong number = TwicUuid.Read(chuid.CardUuid);
Span<byte> encodedUuid = new byte[TwicUuid.EncodedSize];
TwicUuid.Write(number, encodedUuid);
if (!encodedUuid.SequenceEqual(chuid.CardUuid) ||
    !TwicUuid.Matches(encodedUuid, card.Fascn))
    throw new InvalidOperationException("NEXGEN UUID mismatch.");

byte[] security = Read("security.bin");
var parsed = PivSecurity.Read(security);
if (parsed.Cms.IsEmpty || PivSecurity.FindGroup(security, 0x3000) != 2 ||
    PivSecurity.FindGroup(security, 0x3002) != 9)
    throw new InvalidOperationException("Unexpected fixture group mapping.");

Console.WriteLine("Signed identity matched. Checked both CHUID mappings.");
```

The example verifies a detached signature and a certificate before comparing
the identifiers. The last check locates the signed and unsigned CHUID
entries in the test Security Object. Group numbers 2 and 9 refer to this test
card. Read the mapping
on each card before choosing a hash. To authenticate
a mapped object, [validate the attached CMS](/dotnet/cms/), then [check the
corresponding data-group hash](/dotnet/lds/) over the required original bytes.
An absent group yields `null`. Require an explicit match for each mandatory group.

## Preserve card byte order

`TwicUuid.Read` accepts 16 bytes in card order. Passing a UUID through
a default `Guid` byte conversion can reorder fields. Preserve the original
span for comparison. `TwicUuid.Write` accepts values from zero through
99,999,999,999,999. A short destination or invalid number raises
`ArgumentException` and preserves the destination. `Matches` returns
`false` for a different number and raises `ArgumentException` for malformed
input. See [NEXGEN UUIDs](/ffi/#twic-nexgen-uuids) and
[FASC-N encoding](/dotnet/fascn/).

## Select the reader policy

- Read the signed CHUID with `ChuidProfile.TwicSigned`. Pass `wrapped: false`
  for the contents of tag `53`. Only the signed profile supplies the
  [detached ranges](/dotnet/validation/).
- `ChuidProfile.TwicUnsigned` reads an unsigned CHUID on its own. It needs the
  `TCFG007` suppression and a library built with the
  [`TC_FOOTGUN_UNSIGNED_CHUID` switch](/footguns-dotnet/#unsigned-twic-chuid).
  Leave both off unless your reader needs those fields, because anyone can
  write a card with any FASC-N and GUID. Check the record's digest against the
  authenticated Security Object before relying on it.
- Choose `CardProfile.TwicLegacy` or `CardProfile.TwicNexgen` from the card
  profile. Apply the NEXGEN UUID rule only to a NEXGEN identifier.
  `CmsAttributeOids.PivTwic` selects the PIV and TWIC attribute identifiers.
- For a PIV authentication certificate under TWIC reader policy, use
  [the PIV key reference and explicit reader flag](/dotnet/piv-card-check/).
  A rejected certificate raises `ValidationException`. Check expiration,
  cancellation and any required live proof of possession before granting access.

## Read the TWIC Privacy Key and recover a private object

`TwicPrivacy.ReadKey` writes 16 bytes to a caller-owned span. Select
`TwicKeyEncoding` according to the bytes you received.

- `Card` takes the complete binary `DFC101` container.
- `Contents` takes the binary `C0`, `C1` and `C2` fields inside the container.
- `BarcodeHex` takes the hexadecimal text of the `ZTA` field. Preserve
  that field as bytes, including the container prefix.

This second program uses a synthetic barcode and a public AES-128 test key.
It checks a known ciphertext, then decrypts that same value. Use the full
build or enable `TINY_CRYPTO_ENABLE_AAMVA`, `TINY_CRYPTO_ENABLE_TLV`,
`TINY_CRYPTO_ENABLE_TWIC_TPK`, `TINY_CRYPTO_ENABLE_AES` and
`TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO`. Custom builds can select encryption
and decryption independently with `TINY_CRYPTO_TWIC_OBJECT_ENCRYPT` and
`TINY_CRYPTO_TWIC_OBJECT_DECRYPT`.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> barcode =
    "@\n\u001e\rANSI 999999100001ZT00310062ZTZTADFC10118C010000102030405060708090A0B0C0D0E0FC10108C20100\r"u8;
ReadOnlySpan<byte> message = "TWIC synthetic"u8;
byte[] key = new byte[TwicPrivacy.KeySize];
Span<byte> buffer = new byte[message.Length + 16];
try
{
    if (!Aamva.TryFindSubfile(barcode, "ZT"u8, out var zt) ||
        !Aamva.TryFindField(zt, "ZTA"u8, out var field) || field.IsEmpty)
        throw new InvalidOperationException("Missing privacy key field.");

    TwicPrivacy.ReadKey(TwicKeyEncoding.BarcodeHex, field, key);
    message.CopyTo(buffer);
    int size = TwicPrivacy.Encrypt(key, buffer, message.Length);
    if (Convert.ToHexString(buffer[..size]) != "78D74A5163676A2AF47049E0CDA21DB5")
        throw new CryptographicException("Unexpected TWIC ciphertext.");

    int length = TwicPrivacy.Decrypt(key, buffer[..size]);
    if (!buffer[..length].SequenceEqual(message))
        throw new CryptographicException("TWIC round trip failed.");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
    CryptographicOperations.ZeroMemory(buffer);
}
```

### Keep the encrypted length

`Encrypt` adds PKCS#7 padding in place. Reserve up to 16 extra bytes,
including a full block for aligned or empty plaintext. Use the returned
length when sending the encrypted value. For an object read from the card,
pass the exact value of tag `BC` to `Decrypt`. The returned length excludes
padding. The method clears the padding bytes.

Keep the key separate from both the input container and the object.
Invalid lengths and overlapping buffers raise `ArgumentException` and
leave the destination unchanged. An unavailable operation raises
`NotSupportedException`. Failed decryption or invalid padding clears the
ciphertext span and raises `InvalidOperationException`.

### Authenticate recovered fields

The TWIC object cipher checks padding. Authenticate each signed object's
signature and signer path before using its contents. Enciphered printed
information (`DFC109`) carries no signature block. Its contents alone
cannot establish identity.

Keep barcode data, keys, identifiers and biometrics out of logs. Clear
owned sensitive byte buffers with `CryptographicOperations.ZeroMemory`
before returning them to a pool.
