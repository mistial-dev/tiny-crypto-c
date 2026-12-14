<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify signatures and compute P-256 points in .NET

`Ecdsa.VerifyDigest` takes an uncompressed SEC 1 public key and a fixed-width
signature. For P-256, the 65-byte key starts with `04` and contains two 32-byte
coordinates. The 64-byte signature contains `r` followed by `s`. Keep each scalar
exactly 32 bytes long, including leading zeros. Hash the message once
before calling `VerifyDigest`.

## Check a signature and change the digest

The following [.NET example](/dotnet/examples/) uses the SHA-256 signature of
`sample` from [RFC 6979 Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5).
It first checks the published signature, then changes one bit of the digest.
Finally it computes the full public point twice, by adding the public key
to itself and by multiplying it by two.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = Convert.FromHexString(
    "04" +
    "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6" +
    "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
byte[] signature = Convert.FromHexString(
    "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716" +
    "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
byte[] digest = new byte[32];
Digest.Compute(DigestAlgorithm.Sha256, "sample"u8, digest);
if (!Ecdsa.VerifyDigest(EcCurve.P256, key, digest, signature))
    throw new CryptographicException("Published signature rejected.");
digest[0] ^= 1;
if (Ecdsa.VerifyDigest(EcCurve.P256, key, digest, signature))
    throw new CryptographicException("Changed digest accepted.");
Console.WriteLine("Verified the published signature and rejected the changed digest.");

const EcCurve curve = EcCurve.P256;
uint add = EcPoint.GetWork(curve, EcPointOperation.Add);
uint multiply = EcPoint.GetWork(curve, EcPointOperation.Multiply);
if (add == 0 || multiply == 0)
    throw new NotSupportedException("Enable both P-256 point operations.");
uint remaining = checked(add + multiply);
Span<byte> sum = new byte[EcPoint.GetSize(curve)];
byte[] product = new byte[sum.Length];
byte[] two = new byte[32];
two[^1] = 2;
if (!EcPoint.TryAdd(curve, key, key, sum, ref remaining) ||
    !EcPoint.TryMultiply(curve, two, key, product, ref remaining) ||
    !sum.SequenceEqual(product) || remaining != 0)
    throw new CryptographicException("Point doubling failed.");
Console.WriteLine("Both coordinates agree for P + P and 2P.");
```

The first line confirms that verification failed after a one-bit change.
The second confirms that addition and multiplication give the same
point. The check compares both coordinates.

## Match the input format

The method returns `false` for an invalid signature or malformed public key.
An empty digest raises `ArgumentException`. A disabled curve raises
`NotSupportedException`. Treat all three outcomes as a failed verification.

If your protocol carries DER signatures, parse the two scalars with
[`Der.ReadEcdsaSignature`](/dotnet/der/) and left-pad their unsigned magnitudes
to the curve width. Authenticate the public key through
[certificate validation](/dotnet/x509-path/) before relying on the result.

## Budget full-point operations

`EcPoint.GetSize` counts the prefix and both coordinates. For P-256, the
result occupies 65 bytes. The scalar occupies 32 bytes in big-endian order,
so the example puts the public value two in the last byte.

Each operation deducts its cost from `remaining` by reference. A malformed
prefix or wrong width leaves the budget intact. Once arithmetic starts, an
invalid result still costs the full amount. Use one shared budget across an
untrusted batch and stop on `OverflowException`.

`TryAdd` and `TryMultiply` return `false` for invalid points. The destination
changes only on success. Input spans may coincide, as when adding a point to itself.
Keep the destination and work counter separate from each other and the
inputs. Clear any secret scalar after use.

## Check the ECDH calculation with public test points

P-256 defines a starting point called the generator, written `G`.
Multiplying `G` by a private scalar gives the corresponding public point.
Here Alice's scalar is one, so her point is `G`. Bob's scalar is two,
so his point is `2G`. These tiny scalars are public test values.

This second console program uses full-point operations to show how
elliptic curve Diffie-Hellman (ECDH) works. Each side multiplies the
other side's public point by its own scalar. Alice computes `1 × (2G)`
and Bob computes `2 × G`. The budget covers two public points, one
addition to check `2G` and the two shared-point calculations.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

const EcCurve curve = EcCurve.P256;
byte[] generator = Convert.FromHexString(
    "04" +
    "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296" +
    "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
byte[] expected = Convert.FromHexString(
    "04" +
    "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978" +
    "07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1");
byte[] one = new byte[32];
byte[] two = new byte[32];
one[^1] = 1;
two[^1] = 2;
uint add = EcPoint.GetWork(curve, EcPointOperation.Add);
uint multiply = EcPoint.GetWork(curve, EcPointOperation.Multiply);
if (add == 0 || multiply == 0)
    throw new NotSupportedException("Enable P-256 addition and multiplication.");
uint remaining = checked(add + 4 * multiply);
int size = EcPoint.GetSize(curve);

byte[] alice = new byte[size];
byte[] bob = new byte[size];
byte[] doubled = new byte[size];
if (!EcPoint.TryMultiply(curve, one, generator, alice, ref remaining) ||
    !EcPoint.TryMultiply(curve, two, generator, bob, ref remaining) ||
    !EcPoint.TryAdd(curve, generator, generator, doubled, ref remaining) ||
    !alice.AsSpan().SequenceEqual(generator) || !bob.AsSpan().SequenceEqual(expected) ||
    !doubled.AsSpan().SequenceEqual(expected))
    throw new CryptographicException("Public point mismatch.");

byte[] left = new byte[size];
byte[] right = new byte[size];
if (!EcPoint.TryMultiply(curve, one, bob, left, ref remaining) ||
    !EcPoint.TryMultiply(curve, two, alice, right, ref remaining) ||
    !left.AsSpan().SequenceEqual(right) || !left.AsSpan().SequenceEqual(expected) ||
    remaining != 0)
    throw new CryptographicException("Shared point mismatch.");
ReadOnlySpan<byte> x = left.AsSpan(1, 32);
Console.WriteLine($"Both parties obtained 2G with a {x.Length}-byte X coordinate.");
```

The `04` prefix occupies the first byte. The following 32 bytes form the
shared point's X coordinate, including any leading zeros. An
[ECDH protocol](https://www.rfc-editor.org/rfc/rfc5903.html#section-4)
can use that value as input to its [key derivation step](/dotnet/kdf/).
A real exchange needs unpredictable private scalars and authenticated
peer keys. Keep private values out of logs and clear sensitive arrays
with `CryptographicOperations.ZeroMemory` after their last use.
