<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify signatures and compute P-256 points in .NET

`Ecdsa.VerifyDigest` takes an uncompressed SEC 1 public key and a fixed-width
signature. For P-256, the 65-byte key starts with `04` and contains two 32-byte
coordinates. The 64-byte signature contains `r` followed by `s`. Both values
retain their leading zeros.

## Check a signature and change the message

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
Span<byte> digest = stackalloc byte[32];
Digest.Compute(DigestAlgorithm.Sha256, "sample"u8, digest);
if (!Ecdsa.VerifyDigest(EcCurve.P256, key, digest, signature))
    throw new CryptographicException("Published signature rejected.");
digest[0] ^= 1;
if (Ecdsa.VerifyDigest(EcCurve.P256, key, digest, signature))
    throw new CryptographicException("Changed digest accepted.");

const EcCurve curve = EcCurve.P256;
uint add = EcPoint.GetWork(curve, EcPointOperation.Add);
uint multiply = EcPoint.GetWork(curve, EcPointOperation.Multiply);
if (add == 0 || multiply == 0)
    throw new NotSupportedException("Enable both P-256 point operations.");
uint remaining = checked(add + multiply);
Span<byte> sum = stackalloc byte[EcPoint.GetSize(curve)];
Span<byte> product = stackalloc byte[sum.Length];
Span<byte> two = stackalloc byte[32];
two.Clear();
two[^1] = 2;
if (!EcPoint.TryAdd(curve, key, key, sum, ref remaining) ||
    !EcPoint.TryMultiply(curve, two, key, product, ref remaining) ||
    !sum.SequenceEqual(product) || remaining != 0)
    throw new CryptographicException("Point doubling failed.");
```

## Match the input format

The method returns `false` for an invalid signature or malformed public key.
An empty digest raises `ArgumentException`. A disabled curve raises
`NotSupportedException`. Treat all three outcomes as a failed verification.

If your protocol carries DER signatures, parse the two scalars with
[`Der.ReadEcdsaSignature`](/dotnet/der/) and left-pad their unsigned magnitudes
to the curve width. Authenticate the public key through your trust policy
before relying on the result.

## Budget full-point operations

`EcPoint.GetSize` counts the prefix and both coordinates. For P-256, the
result occupies 65 bytes. The scalar occupies 32 bytes in big-endian order,
so the example puts the public value two in the last byte.

Each operation deducts its cost from `remaining` by reference. A malformed
prefix or wrong width leaves the budget intact. Once arithmetic starts, an
invalid result still costs the full amount. Use one shared budget across an
untrusted batch and stop on `OverflowException`.

`TryAdd` and `TryMultiply` return `false` for invalid points. The destination
changes only on success. Input spans may coincide, as `key` does in the sum.
Keep the destination and work counter separate from each other and the
inputs. Clear any secret scalar after use.
