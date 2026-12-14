<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC, CMAC, a retail MAC or KMAC256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/dotnet/aead/).

## Change one bit in the tag

Follow the [.NET setup](/dotnet/examples/), replace `Program.cs` with
the program below, then run `dotnet run`.

The program generates a fresh key for each run.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] tag = new byte[32];
const MacAlgorithm algorithm = MacAlgorithm.HmacSha256;
try
{
    Mac.Compute(algorithm, key, "payload"u8, tag);
    if (!Mac.Verify(algorithm, key, "payload"u8, tag))
        throw new CryptographicException("Authentic message rejected");

    tag[0] ^= 1;
    if (Mac.Verify(algorithm, key, "payload"u8, tag))
        throw new CryptographicException("Changed tag accepted");
    Console.WriteLine("Changed tag rejected");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

Expect `Changed tag rejected`. The first verification checks the tag that the
sender created. The second flips the low bit of its first byte. A receiver
should discard the message when verification fails.

## Decide which bytes to authenticate

Specify the exact encoding of every field. For example, a newline after
`payload` changes the tag. If a receiver must detect replay, include a
sequence number in the authenticated bytes and track the numbers already
accepted. A valid tag alone can travel with a replayed message.

Use the verifier with the tag length required by your protocol. This example
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/dotnet/hash/).

## Check AES-CMAC against a published tag

When a protocol specifies CMAC, both parties use a block cipher to
authenticate the message. [RFC 4493, example 2](https://www.rfc-editor.org/rfc/rfc4493.html#section-4)
gives the expected 16-byte AES tag for one block. This program also
checks an eight-byte TDEA-CMAC for [legacy systems](/dotnet/des/).
Both keys are public test values. Run each example as its own console
program.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

static void Check(MacAlgorithm algorithm, byte[] key, ReadOnlySpan<byte> message,
    string expected)
{
    int size = expected.Length / 2;
    if (Mac.GetGenerationSize(algorithm) != size || Mac.GetVerificationSize(algorithm) != size)
        throw new NotSupportedException($"Build lacks {algorithm} generation or verification.");
    byte[] tag = new byte[size];
    Mac.Compute(algorithm, key, message, tag);
    if (Convert.ToHexString(tag) != expected || !Mac.Verify(algorithm, key, message, tag))
        throw new CryptographicException("CMAC mismatch.");
    Console.WriteLine($"{algorithm} {Convert.ToHexString(tag)}");
    tag[0] ^= 1;
    if (Mac.Verify(algorithm, key, message, tag))
        throw new CryptographicException("Changed tag accepted.");
}

Check(MacAlgorithm.AesCmac, Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C"),
    Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172A"),
    "070A16B46B4D4144F79BDD9DD04A287C");
Check(MacAlgorithm.DesCmac,
    Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123"),
    "payload"u8, "B15E40D9F4764737");
```

`DesCmac` selects DES with an 8-byte key, two-key TDEA with 16 bytes
and three-key TDEA with 24 bytes. Reserve these for existing protocols.
`AesCmac` uses the build's fixed AES key width. For runtime selection,
pass `MacAlgorithm.AesDynamicCmac` and the key to `IncrementalMac`.
Use the full 16-byte tag. Check `IncrementalMac.GetSize` and
`Mac.GetVerificationSize` separately. A build may enable only generation.

## Reproduce a retail MAC

A terminal may specify ISO 9797-1 Algorithm 3 with padding method 2.
The seven bytes of `payload` need one more byte to fill the block.
Method 2 appends `0x80` and enough zeros to reach a block boundary.
Pass the original bytes so the library can apply that padding once.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
const Iso9797Algorithm algorithm = Iso9797Algorithm.Algorithm3;
const Iso9797Padding padding = Iso9797Padding.Method2;
ReadOnlySpan<byte> message = "payload"u8;
byte[] tag = new byte[Iso9797.TagLengthInBytes];
Iso9797.Compute(algorithm, padding, key, message, tag);
if (Convert.ToHexString(tag) != "0CB43F9EC8D635AE" ||
    !Iso9797.Verify(algorithm, padding, key, message, tag))
    throw new CryptographicException("Retail MAC mismatch.");
Console.WriteLine(Convert.ToHexString(tag));
tag[0] ^= 1;
if (Iso9797.Verify(algorithm, padding, key, message, tag))
    throw new CryptographicException("Changed retail MAC accepted.");
```

`Algorithm3` requires a 16-byte key. Use `Algorithm3ThreeKeyExtension`
for the 24-byte extension or `Algorithm1` for Algorithm 1 with 16 or
24 bytes. `None` requires nonempty input in whole eight-byte blocks.
`Method1` fills a partial or empty block with zeros. On aligned input,
`Method2` adds an entire block. Check the padding choice if the result
differs from a terminal's tag.

## Bind a KMAC256 tag to an application

[KMAC256](https://csrc.nist.gov/pubs/sp/800/185/final) takes a customization
string. A receiver expecting `demo` will reject a tag for `other`. The tag
length also enters the calculation. For a 32-byte field, pass a 32-byte
destination. Truncating a longer KMAC output gives a different answer.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = new byte[32];
for (int i = 0; i < key.Length; ++i)
    key[i] = (byte)(0x40 + i);
ReadOnlySpan<byte> message = "payload"u8;
byte[] tag = new byte[32];
Kmac256.Compute(key, message, tag, "demo"u8);
if (!Kmac256.Verify(key, message, tag, "demo"u8))
    throw new CryptographicException("Authentic KMAC256 tag rejected.");
if (Kmac256.Verify(key, message, tag, "other"u8))
    throw new CryptographicException("Wrong application accepted.");
Console.WriteLine(Convert.ToHexString(tag));
tag[0] ^= 1;
if (Kmac256.Verify(key, message, tag, "demo"u8))
    throw new CryptographicException("Changed tag accepted.");
```

Expect a tag beginning with `D0C2CCAC`. For chunked HMAC, CMAC or ISO 9797
input, use `IncrementalMac`. For KMAC use `IncrementalKmac256`. Append
chunks with `AppendData` in order and call `Finish` once. A `using`
block disposes of the native state if you leave early.

A verification mismatch returns `false`. An unavailable operation throws
`NotSupportedException`. Check the protocol tag length before verifying.
Invalid lengths can raise `ArgumentException`. Use `shortTag: true` only
for a permitted short length required by the protocol, with limits on
failed attempts.

## Authenticate a message in two reads

A connection can deliver `pay` and `load` in separate reads. Start a
stream once for the message, feed both pieces in order and finish once.
The result must match the tag for `payload` in one call. Computing a
separate tag for each read would make the result depend on the network.

This program uses a public test key and prints one line per algorithm.
The middle column holds the full HMAC or a 32-byte KMAC256. The last
column reproduces an existing four-byte field. Only use short tags when
a protocol requires them and limits failed attempts. Select the algorithm
and length from the protocol before accepting a message. The loop below
compares formats on test data. A receiver should check just the agreed
format. Reserve SHA-1 for legacy traffic.

Use the full native build and run this as a separate
[console program](/dotnet/examples/).

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = new byte[32];
for (int i = 0; i < key.Length; ++i)
    key[i] = (byte)(0x40 + i);
ReadOnlySpan<byte> message = "payload"u8;
(string Label, MacAlgorithm Algorithm)[] algorithms = [
    ("hmac-sha1", MacAlgorithm.HmacSha1),
    ("hmac-sha224", MacAlgorithm.HmacSha224),
    ("hmac-sha256", MacAlgorithm.HmacSha256),
    ("hmac-sha384", MacAlgorithm.HmacSha384),
    ("hmac-sha512", MacAlgorithm.HmacSha512)
];

foreach (var (label, algorithm) in algorithms)
{
    int size = Mac.GetGenerationSize(algorithm);
    if (size == 0 || size != IncrementalMac.GetSize(algorithm) ||
        size != Mac.GetVerificationSize(algorithm))
        throw new NotSupportedException($"Build needs all three operations for {algorithm}.");

    byte[] full = new byte[size];
    Mac.Compute(algorithm, key, message, full);
    using var stream = new IncrementalMac(algorithm, key);
    stream.AppendData(message[..3]);
    stream.AppendData(message[3..]);
    byte[] streamed = new byte[size];
    if (stream.Finish(streamed) != size || !streamed.AsSpan().SequenceEqual(full))
        throw new CryptographicException("HMAC streams disagree.");
    CheckHmac(algorithm, key, message, full);

    if (Mac.GetMinimumSize(algorithm, shortTag: true) is 0 or > 4 ||
        Mac.GetMinimumSize(algorithm) <= 4)
        throw new NotSupportedException("Build cannot check four-byte HMACs.");
    byte[] shortTag = new byte[4];
    Mac.Compute(algorithm, key, message, shortTag, shortTag: true);
    if (!shortTag.AsSpan().SequenceEqual(full.AsSpan(0, 4)))
        throw new CryptographicException("Unexpected short HMAC.");
    CheckHmac(algorithm, key, message, shortTag, shortTag: true);
    Console.WriteLine($"{label} {Convert.ToHexString(full)} {Convert.ToHexString(shortTag)}");
}

MacOperation[] operations = [MacOperation.Generate, MacOperation.Stream, MacOperation.Verify];
foreach (MacOperation operation in operations)
    if (!Kmac256.IsAvailable(operation))
        throw new NotSupportedException($"Build lacks KMAC256 {operation}.");

if (Kmac256.GetMinimumSize(shortTag: true) is 0 or > 4 || Kmac256.GetMinimumSize() <= 4)
    throw new NotSupportedException("Build cannot check four-byte KMACs.");
byte[] regular = ComputeKmac(key, message, 32);
byte[] compact = ComputeKmac(key, message, 4, shortTag: true);
Console.WriteLine($"kmac256 {Convert.ToHexString(regular)} {Convert.ToHexString(compact)}");

static void CheckHmac(MacAlgorithm algorithm, byte[] key, ReadOnlySpan<byte> message,
    byte[] tag, bool shortTag = false)
{
    if (!Mac.Verify(algorithm, key, message, tag, shortTag))
        throw new CryptographicException("HMAC rejected.");
    byte[] changed = tag[..];
    changed[0] ^= 1;
    if (Mac.Verify(algorithm, key, message, changed, shortTag))
        throw new CryptographicException("Changed HMAC accepted.");
}

static byte[] ComputeKmac(byte[] key, ReadOnlySpan<byte> message, int size, bool shortTag = false)
{
    ReadOnlySpan<byte> custom = "demo"u8;
    byte[] tag = new byte[size];
    Kmac256.Compute(key, message, tag, custom, shortTag);
    using var stream = new IncrementalKmac256(key, custom);
    stream.AppendData(message[..3]);
    stream.AppendData(message[3..]);
    byte[] streamed = new byte[size];
    if (stream.Finish(streamed, shortTag) != size || !streamed.AsSpan().SequenceEqual(tag) ||
        !Kmac256.Verify(key, message, tag, custom, shortTag))
        throw new CryptographicException("KMAC256 failed.");
    streamed[0] ^= 1;
    if (Kmac256.Verify(key, message, streamed, custom, shortTag))
        throw new CryptographicException("Changed KMAC256 accepted.");
    return tag;
}
```

The four-byte HMAC-SHA-256 is `3b3c7b98`, the first four bytes of the
full result. KMAC256 gives `a9135fa6` for four bytes, while its 32-byte
result starts with `d0c2ccac`. The requested length changes the input.
Open a fresh KMAC256 stream for each length.
The `shortTag: true` option selects the short-tag API for this field.

## Stream a CMAC and check an existing four-byte format

Use [NIST AES-CMAC example 2](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf)
for each AES key width. To verify all three dynamic tags, configure
the full build with `-DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256`.

Suppose a reader returns the first seven bytes of an AES block, then the
remaining nine. Pass each span to the same `IncrementalMac`. The fixed
and dynamic AES-128 streams should agree. A 192- or 256-bit key changes
the tag but keeps its length at 16 bytes.

Run this separate [console program](/dotnet/examples/) with the full
native build. The public test keys come from the [AES guide](/dotnet/aes/)
and the legacy examples above. The four-byte checks apply only to
existing formats that require short tags.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

static byte[] Cmac(MacAlgorithm algorithm, byte[] key, ReadOnlySpan<byte> message, int split)
{
    using var stream = new IncrementalMac(algorithm, key);
    if (algorithm == MacAlgorithm.AesCmac)
        stream.SetIv(new byte[16]);
    stream.AppendData(message[..split]);
    stream.AppendData(message[split..]);
    byte[] tag = new byte[stream.TagLengthInBytes];
    if (stream.Finish(tag) != tag.Length || !Mac.Verify(algorithm, key, message, tag))
        throw new CryptographicException("CMAC verification failed.");
    tag[0] ^= 1;
    if (Mac.Verify(algorithm, key, message, tag))
        throw new CryptographicException("Changed CMAC accepted.");
    tag[0] ^= 1;
    return tag;
}

static void CheckShort(MacAlgorithm algorithm, byte[] key, ReadOnlySpan<byte> message,
                       ReadOnlySpan<byte> full)
{
    byte[] tag = new byte[4];
    Mac.Compute(algorithm, key, message, tag, shortTag: true);
    if (!tag.AsSpan().SequenceEqual(full[..4]) ||
        !Mac.Verify(algorithm, key, message, tag, shortTag: true))
        throw new CryptographicException("Four-byte CMAC failed.");
    tag[0] ^= 1;
    if (Mac.Verify(algorithm, key, message, tag, shortTag: true))
        throw new CryptographicException("Changed four-byte CMAC accepted.");
}

byte[] block = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172A");
byte[][] keys = [
    Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C"),
    Convert.FromHexString("8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B"),
    Convert.FromHexString("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4")
];
byte[] fixedTag = Cmac(MacAlgorithm.AesCmac, keys[0], block, 7);
if (Convert.ToHexString(fixedTag) != "070A16B46B4D4144F79BDD9DD04A287C")
    throw new CryptographicException("RFC 4493 mismatch.");
CheckShort(MacAlgorithm.AesCmac, keys[0], block, fixedTag);
foreach (byte[] key in keys)
{
    byte[] tag = Cmac(MacAlgorithm.AesDynamicCmac, key, block, 7);
    if (key.Length == 16 && !tag.AsSpan().SequenceEqual(fixedTag))
        throw new CryptographicException("AES-128 streams disagree.");
    Console.WriteLine($"aes{key.Length * 8} {Convert.ToHexString(tag)}");
}

ReadOnlySpan<byte> message = "payload"u8;
byte[] tdeaKey = Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
byte[] tdea = Cmac(MacAlgorithm.DesCmac, tdeaKey, message, 3);
CheckShort(MacAlgorithm.DesCmac, tdeaKey, message, tdea);
Console.WriteLine($"tdea {Convert.ToHexString(tdea)}");

const Iso9797Algorithm algorithm = Iso9797Algorithm.Algorithm3;
const Iso9797Padding padding = Iso9797Padding.Method2;
byte[] retailKey = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
using var retail = new IncrementalMac(algorithm, padding, retailKey);
retail.AppendData(message[..3]);
retail.AppendData(message[3..]);
byte[] full = new byte[retail.TagLengthInBytes];
if (retail.Finish(full) != full.Length || !Iso9797.Verify(algorithm, padding, retailKey, message, full))
    throw new CryptographicException("Retail MAC failed.");
full[0] ^= 1;
if (Iso9797.Verify(algorithm, padding, retailKey, message, full))
    throw new CryptographicException("Changed retail MAC accepted.");
full[0] ^= 1;
byte[] shortTag = new byte[4];
Iso9797.Compute(algorithm, padding, retailKey, message, shortTag, shortTag: true);
if (!shortTag.AsSpan().SequenceEqual(full.AsSpan(0, 4)) ||
    !Iso9797.Verify(algorithm, padding, retailKey, message, shortTag, shortTag: true))
    throw new CryptographicException("Four-byte retail MAC failed.");
shortTag[0] ^= 1;
if (Iso9797.Verify(algorithm, padding, retailKey, message, shortTag, shortTag: true))
    throw new CryptographicException("Changed four-byte retail MAC accepted.");
Console.WriteLine($"retail {Convert.ToHexString(full)}");
```

The all-zero initial chaining value is the standard CMAC default.
Call `SetIv` before the first nonempty append. Fixed AES-CMAC takes
16 bytes and DES-CMAC takes eight. Dynamic AES-CMAC uses its standard
initial value and requires the full tag. Enable streaming and verification
for each key width in the native build.

The legacy streams process `pay` followed by `load`. Retail MAC padding
applies once to the complete message. `Finish` writes the full tag and
consumes the stream. The one-shot calls use a four-byte destination and
explicitly select the short-tag policy. Enforce the agreed length before
verification and limit failed attempts. Use full tags for new formats.
