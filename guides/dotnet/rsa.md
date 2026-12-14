<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in .NET

Pass the modulus and exponent as unsigned, minimal big-endian byte strings.
`Rsa.VerifyV15Digest` verifies PKCS #1 v1.5, and `Rsa.VerifyPssDigest` takes
both hash choices and the expected salt length. Select the scheme from your
protocol before checking the signature.

## Test RSA-PSS interoperability

This [.NET console example](/dotnet/examples/) creates an ephemeral RSA key
with the platform provider and verifies its signature with Tiny-Crypto. It
uses SHA-256 for both the message hash and MGF1, with a 32-byte salt.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

using var signer = RSA.Create(2048);
RSAParameters key = signer.ExportParameters(false);
byte[] digest = SHA256.HashData("message"u8);
byte[] signature = signer.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
const DigestAlgorithm hash = DigestAlgorithm.Sha256;
if (!Rsa.VerifyPssDigest(hash, hash, 32, key.Modulus, key.Exponent, digest, signature))
    throw new CryptographicException("RSA-PSS verification failed.");
signature[0] ^= 1;
if (Rsa.VerifyPssDigest(hash, hash, 32, key.Modulus, key.Exponent, digest, signature))
    throw new CryptographicException("Damaged signature accepted.");
```

## Check the parameters

A mismatch returns `false`. An unavailable scheme or key width raises
`NotSupportedException`. A negative salt length raises
`ArgumentOutOfRangeException`. Never switch schemes after a mismatch.

When importing DER, use [`Der.ReadRsaPublic`](/dotnet/der/) on the PKCS #1
public key. Preserve the full signature width even when its first byte is zero.
