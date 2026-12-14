<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in .NET

Pass the modulus and exponent as unsigned, minimal big-endian byte strings.
`Rsa.VerifyV15Digest` verifies PKCS #1 v1.5, and `Rsa.VerifyPssDigest` takes
both hash choices and the expected salt length. Select the scheme from your
protocol before checking the signature.

## Test RSA-PSS and PKCS #1 v1.5 interoperability

This [.NET console example](/dotnet/examples/) creates an ephemeral RSA key
with the platform provider and verifies its signature with Tiny-Crypto. It
uses SHA-256 twice in the PSS scheme. The first hash argument identifies
the message digest. The second selects the hash for the mask generation
function (MGF1). The next argument sets the expected salt length to 32 bytes.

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

byte[] v15 = signer.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
if (!Rsa.VerifyV15Digest(hash, key.Modulus, key.Exponent, digest, v15))
    throw new CryptographicException("PKCS #1 v1.5 verification failed.");
digest[^1] ^= 1;
if (Rsa.VerifyV15Digest(hash, key.Modulus, key.Exponent, digest, v15))
    throw new CryptographicException("Changed digest accepted.");
```

## Check the parameters

For this 2048-bit key, each signature occupies 256 bytes. The digest takes
32 bytes. Hash exactly the signed bytes once and pass the digest alongside
the hash identifier. `ExportParameters(false)` gives the verifier only the
public key components. In an application, authenticate their origin before
checking the signature.

The program generates a separate signature for each scheme. PSS signatures
can vary between runs, so the test checks verification and rejects a change
to the signature. The v1.5 check instead changes the supplied digest.

A mismatch returns `false`. An unavailable scheme or key width raises
`NotSupportedException`. A negative salt length raises
`ArgumentOutOfRangeException`. Never switch schemes after a mismatch.

When importing DER, use [`Der.ReadRsaPublic`](/dotnet/der/) on the PKCS #1
public key. Preserve the full signature width even when its first byte is zero.
