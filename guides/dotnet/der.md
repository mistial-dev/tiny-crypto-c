<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read DER values and key containers in .NET

## Check for absent parameters and explicit NULL

Run these three programs separately. Follow the [.NET setup](/dotnet/examples/)
for the full build, replace `Program.cs` with one example at a time and
run `dotnet run`.

Both rows identify SHA-256. The first program checks the same nine OID
bytes in each row, then examines the parameters. An empty `Parameters`
span means the sender left out the field. When the field is present, `Der.ValidateNull` checks that its
two bytes really encode NULL.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] sha256 = Convert.FromHexString("608648016503040201");
byte[] withNull = Convert.FromHexString("300D06096086480165030402010500");
byte[] without = Convert.FromHexString("300B0609608648016503040201");

var first = Der.ReadAlgorithmIdentifier(without);
if (!first.Oid.SequenceEqual(sha256) || !first.Parameters.IsEmpty)
    throw new InvalidOperationException("Expected SHA-256 without parameters.");

var second = Der.ReadAlgorithmIdentifier(withNull);
if (!second.Oid.SequenceEqual(sha256) || second.Parameters.Length != 2)
    throw new InvalidOperationException("Expected SHA-256 with parameters.");
Der.ValidateNull(second.Parameters);

try
{
    Der.ReadAlgorithmIdentifier(withNull.AsSpan(0, withNull.Length - 1));
    throw new InvalidOperationException("Truncated sequence accepted.");
}
catch (ArgumentException)
{
    // The sequence still declares 13 bytes, but only 12 remain.
}
Console.WriteLine("SHA-256, absent and NULL, truncation rejected");
```

`Oid` contains only the identifier bytes. `Parameters` includes its tag
and length, so a NULL parameter occupies two bytes. The last call hides
the final byte with `AsSpan`. If the reader accepts that short input,
the program throws an exception instead of printing the success line.

## Read a sequence and its contents

The sequence `30 04 02 02 00 80` contains one INTEGER. The outer tag
and length (`30 04`) enclose the four bytes `02 02 00 80`. The inner
tag and length (`02 02`) leave two bytes of signed content, `00 80`.
The leading zero makes the number positive. Without it, `80` has its
sign bit set and represents −128.

Use `ReadUInt32` when you have the entire INTEGER, including its tag and
length. Use `ReadUInt32Contents` when another reader has already removed
them. Both still need the leading zero here. `ReadPositiveInteger` removes
that zero and returns the unsigned magnitude, a single byte.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

var encoded = Der.ReadSequence(Convert.FromHexString("300402020080"));
var integer = Der.ReadInteger(encoded);
Der.ValidateIntegerContents(integer.TwosComplement);
uint value = Der.ReadUInt32(encoded);
var magnitude = Der.ReadPositiveInteger(encoded);
if (integer.IsNegative || integer.TwosComplement.Length != 2 ||
    magnitude.Length != 1 || magnitude[0] != 128 || value != 128 ||
    Der.ReadUInt32Contents(integer.TwosComplement) != value)
    throw new InvalidOperationException("Expected positive 128.");

byte[] negative = Convert.FromHexString("020180");
if (!Der.ReadInteger(negative).IsNegative)
    throw new InvalidOperationException("Missing sign bit.");
try
{
    Der.ReadUInt32(negative);
    throw new InvalidOperationException("Accepted a negative unsigned value.");
}
catch (ArgumentException)
{
    // The signed reader accepts this INTEGER. The unsigned reader rejects it.
}

var member = Der.ReadSet(Convert.FromHexString("31030101FF"));
if (!Der.ReadBoolean(member))
    throw new InvalidOperationException("Expected a SET containing true.");

var oid = Der.ReadOid(Convert.FromHexString("06032A0304"));
Der.ValidateOidContents(oid);
if (!oid.SequenceEqual(Convert.FromHexString("2A0304")))
    throw new InvalidOperationException("Expected OID 1.2.3.4.");
Der.ValidateNull(Convert.FromHexString("0500"));

var bits = Der.ReadBitString(Convert.FromHexString("030203A0"));
int bitCount = bits.Payload.Length * 8 - bits.UnusedBits;
if (bitCount != 5 || bits.Payload[0] != 0xa0)
    throw new InvalidOperationException("Expected the five bits 10100.");

var signature = Der.ReadEcdsaSignature(Convert.FromHexString("300702020080020103"));
if (!signature.R.SequenceEqual(magnitude) || signature.S.Length != 1 || signature.S[0] != 3)
    throw new InvalidOperationException("Unexpected ECDSA components.");
Console.WriteLine($"{value}, true, 1.2.3.4, {bitCount} bits, r={signature.R[0]} s={signature.S[0]}");
```

In the OID, `2A` encodes the first two numbers together as
`40 × 1 + 2 = 42`. The remaining bytes give 3 and 4. In the BIT STRING,
the first content byte (`03`) says to ignore the last three bits of
`A0` (`10100000` in binary). That leaves five bits.

The ECDSA example reads two positive integers from a sequence. It prints
their values, `r=128 s=3`. To verify a real signature, use the
[elliptic curve guide](/dotnet/ec/) with the intended key and digest.

## Compare the public fields in two RSA containers

A SubjectPublicKeyInfo (SPKI) wraps the public key in a BIT STRING.
A PKCS #8 PrivateKeyInfo wraps the private key in an OCTET STRING.
Both wrappers name the key algorithm. Check both identifiers before
passing the inner bytes to the PKCS #1 readers.

These tiny numbers make the example easy to inspect. The modulus
`0C A1` is 3233, and the exponent `11` is 17. Use this key only for
parsing exercises.

```csharp
using System;
using System.Numerics;
using OpenPhysical.TinyCryptoNet;

byte[] publicBytes = Convert.FromHexString(
    "301B300D06092A864886F70D0101010500030A00300702020CA1020111");
byte[] privateBytes = Convert.FromHexString(
    "3033020100300D06092A864886F70D0101010500041F301D02010002020CA1" +
    "02011102020AC102013D020135020135020131020126");
byte[] rsaEncryption = Convert.FromHexString("2A864886F70D010101");

var spki = Der.ReadSubjectPublicKey(publicBytes);
var info = Der.ReadPrivateKeyInfo(privateBytes);
if (!spki.Algorithm.Oid.SequenceEqual(rsaEncryption) ||
    !info.Algorithm.Oid.SequenceEqual(rsaEncryption))
    throw new InvalidOperationException("Expected two rsaEncryption identifiers.");
Der.ValidateNull(spki.Algorithm.Parameters);
Der.ValidateNull(info.Algorithm.Parameters);

// In this fixture the BIT STRING follows a 2-byte header and a 15-byte algorithm.
var bits = Der.ReadBitString(publicBytes.AsSpan(17));
if (bits.UnusedBits != 0 || !bits.Payload.SequenceEqual(spki.Key))
    throw new InvalidOperationException("Expected a byte-aligned public key.");

var publicKey = Der.ReadRsaPublic(spki.Key);
var privateKey = Der.ReadRsaPrivate(info.Key);
if (!publicKey.Modulus.SequenceEqual(privateKey.Modulus) ||
    !publicKey.Exponent.SequenceEqual(privateKey.PublicExponent))
    throw new InvalidOperationException("The public fields differ.");

var n = new BigInteger(publicKey.Modulus, isUnsigned: true, isBigEndian: true);
var e = new BigInteger(publicKey.Exponent, isUnsigned: true, isBigEndian: true);
if (n != 3233 || e != 17)
    throw new InvalidOperationException("Unexpected toy key.");
var unaligned = (byte[])publicBytes.Clone();
unaligned[19] = 1;
unaligned[28] &= 0xfe;
try
{
    Der.ReadSubjectPublicKey(unaligned);
    throw new InvalidOperationException("Expected a partial byte to fail.");
}
catch (ArgumentException)
{
    // A public key needs a whole number of bytes.
}
Console.WriteLine($"Matching public fields, n={n} e={e}");
```

`ReadSubjectPublicKey` checks byte alignment and gives you the payload
in `Key`. The extra BIT STRING read shows where that payload came from.
Offset 17 belongs to this sample. For other keys use `spki.Key` directly.

Matching public fields establishes that both containers describe the
same public key. Private-key arithmetic and [signature verification](/dotnet/rsa/)
require separate checks. The returned spans borrow the original arrays.
Keep those bytes unchanged until the last use of every view.

An invalid encoding raises `ArgumentException`. The
[DER reader reference](/ffi/#der-readers) lists the supported structures.
