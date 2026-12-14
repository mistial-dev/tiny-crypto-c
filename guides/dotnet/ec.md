<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify P-256 signatures in .NET

`Ecdsa.VerifyDigest` takes an uncompressed SEC 1 public key and a fixed-width
signature. For P-256, the 65-byte key starts with `04` and contains two 32-byte
coordinates. The 64-byte signature contains `r` followed by `s`. Both values
retain their leading zeros.

## Check a signature and change the message

The following [.NET example](/dotnet/examples/) uses the SHA-256 signature of
`sample` from [RFC 6979 Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5).
It first checks the published signature, then changes one bit of the digest.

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
```

## Match the input format

The method returns `false` for an invalid signature or malformed public key.
An empty digest raises `ArgumentException`. A disabled curve raises
`NotSupportedException`. Treat all three outcomes as a failed verification.

If your protocol carries DER signatures, parse the two scalars with
[`Der.ReadEcdsaSignature`](/dotnet/der/) and left-pad their unsigned magnitudes
to the curve width. Authenticate the public key through your trust policy
before relying on the result.
