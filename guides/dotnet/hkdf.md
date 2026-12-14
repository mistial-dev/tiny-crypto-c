<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive keys with HKDF in .NET

`Hkdf.Derive` takes salt, input key material and context bytes in that order.
The size of the output span determines the requested key length.
`Hkdf.GetSize` reports the selected hash length, which can differ from the
length of the key you want.

## Check HKDF-SHA-256

Run [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1)
in the [.NET example project](/dotnet/examples/). The public vector requests
42 output bytes from a 32-byte hash.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

const DigestAlgorithm hash = DigestAlgorithm.Sha256;
if (Hkdf.GetSize(hash, HkdfOperation.Derive) == 0)
    throw new NotSupportedException("Enable HKDF-SHA-256 derivation.");
byte[] salt = Convert.FromHexString("000102030405060708090A0B0C");
byte[] info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");
Span<byte> ikm = new byte[22];
ikm.Fill(0x0B);
Span<byte> output = new byte[42];
if (Hkdf.GetSize(hash, HkdfOperation.Extract) != 32 ||
    Hkdf.GetSize(hash, HkdfOperation.Expand) != 32)
    throw new NotSupportedException("Enable both HKDF-SHA-256 stages.");
Span<byte> prk = new byte[32];
try
{
    Hkdf.Derive(hash, salt, ikm, info, output);
    byte[] expected = Convert.FromHexString(
        "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C" +
        "5DB02D56ECC4C5BF34007208D5B887185865");
    if (!CryptographicOperations.FixedTimeEquals(output, expected))
        throw new CryptographicException("HKDF check failed.");

    int count = Hkdf.Extract(hash, salt, ikm, prk);
    byte[] expectedPrk = Convert.FromHexString(
        "077709362C2E32DF0DDC3F0DC47BBA63" +
        "90B6C73BB50F9C3122EC844AD7C2B3E5");
    if (!CryptographicOperations.FixedTimeEquals(prk[..count], expectedPrk))
        throw new CryptographicException("Unexpected extracted key.");
    output.Clear();
    Hkdf.Expand(hash, prk[..count], info, output);
    if (!CryptographicOperations.FixedTimeEquals(output, expected))
        throw new CryptographicException("HKDF expansion failed.");
}
finally
{
    CryptographicOperations.ZeroMemory(prk);
    CryptographicOperations.ZeroMemory(output);
    CryptographicOperations.ZeroMemory(ikm);
}
```

## Choose one call or two

Use `Derive` for a single output. If a protocol uses one extraction with
several contexts, use `Extract` once, then call `Expand` with each distinct
`info` value. The example verifies the intermediate pseudorandom key (PRK)
before expanding it. An empty salt is valid.

`Expand` accepts a PRK at least one digest long. Both `Derive` and `Expand`
fill the entire destination, from one byte through 255 digest lengths
(8,160 bytes for SHA-256). Slice a larger buffer to the requested length.
A short PRK or overlapping destination raises `ArgumentException`. An
unavailable operation raises `NotSupportedException`.

## Separate uses of the same secret

Use the exact context encoding your protocol assigns to each key. Swapping
salt and input material or adding a terminating zero changes the derivation.
With the same key and context, the first 16 bytes of a 32-byte expansion
match the 16-byte expansion. Give keys with different purposes distinct
context values.
Keep the destination disjoint from all inputs. For separate extract and expand
steps, [check each operation](/ffi/#keys-and-authenticated-packets) with
`Hkdf.GetSize`, and clear the intermediate key when you finish.
