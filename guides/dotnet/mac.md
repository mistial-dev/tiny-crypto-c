<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC-SHA-256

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
