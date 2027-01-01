<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in .NET

Two senders signed the same four bytes, `Test`, with the same RSA-2048 key.
One used PKCS #1 v1.5 and the other used PSS. Both signatures are 256 bytes
long. Choose the verifier from the protocol because the length alone tells
you nothing about the padding.

## Check both signatures and reject a changed digest

Use the [full .NET build](/dotnet/examples/). Save the program below as
`Program.cs` and run `dotnet run`. The public key and signatures come from
case 3 of the Wycheproof files `rsa_signature_2048_sha256_test.json` and
`rsa_pss_2048_sha256_mgf1_32_test.json`. The Base64 strings preserve every
byte, including leading zeros in a signature.

[Hash](/dotnet/hash/) the exact message once. Adding a newline changes the
digest. For PSS, the first hash argument identifies the message digest and
the second selects the mask generation function's hash (MGF1). This fixture
uses SHA-256 for both and a 32-byte salt.

The encoding check calls `Rsa.RawPublic`. It needs the `TCFG004` suppression
in the program and a native library built with the
[`TC_FOOTGUN_RSA_RAW` switch](/footguns-dotnet/#raw-rsa). Both are off by
default because RSA without a padding scheme gives no security. Applications
decide with the verification methods and leave them off. Add `-DTINY_CRYPTO_FOOTGUN_RSA_RAW=ON` to the CMake configure command and rebuild.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCFG004 // Raw RSA, a footgun, to inspect encodings.

byte[] modulus = Convert.FromBase64String(
    "orRRoH0KpfluRVZxUTVQUUqKW0YuvvcXCU+h/ugiJOY3+XRtP3yv0xh42AMltu9aFwD2" +
    "WQO0aUKeidbqyIRQl7WrOTGJ25JRLtincRoSU/rNIPecFegkfz0+QuRuSMmOJUov6XZT" +
    "E6A+/48X4aApOXofomqNzib0kO2BKZYV2YFMItphBCjgnH2WWFlCZvXAIdD87KCNlFoS" +
    "voLeTR7Oa0wDFFtdNJXU7VQR64eNrwX9evw+Ca2g8RJkIvWQl1oZaYFvSGmLy7obTZyu" +
    "edRg2Pn4Xnl1AF2bwixOWsD3waRdElaaYoB9O5oC5aUw53MGb0U9H1tMLpz3ggKD90K5" +
    "1Q==");
byte[] exponent = [1, 0, 1];
byte[] v15 = Convert.FromBase64String(
    "JkSR6ETBGfFOQlwDKCE5pVjc2uuCpGKBc81Af9MZ+QdurrwN2HocIuTReDkJaIbVip1b" +
    "f3rrY+/sVsRax76tQgO2iG4fqpDgKOwK4JTUa/P5fv3RkEXPvCWhq9okMmOfmHZAXA1o" +
    "+O2/BHwSpFT3aB1dWitUvTcj0ZPbrUM4uq11MmQAbi0IkxxLi7eaocnK0Q62YF+HxYMf" +
    "bisI4AL5xvIRQfWEHZJyfdPh2Zw2vFYNo8kGffmfyvgYlB9yWIvjMDK60iyvZwQiO7EU" +
    "1XW20C2dIitYAAXZMOj0DM6fZy7rtjSiAXfYQ1FieWS4PyBT1zaoSrGgBfY71bqUPeYg" +
    "XA==");
byte[] pss = Convert.FromBase64String(
    "QB6wPNtHyogDPjAw9r3susj1yPwd1qE9I9N57ZorMJiR0T10/qnSHRWbnm2PN++iSJli" +
    "4kVV9W3UNP8dMc5Pn1q9PyLL6otpHWoR5E77g+K8oVXmoWQyXg/eKohlr9XJ9RFhqdYV" +
    "9ir37C4xs+WrZJwWRJDTHYjPrjW4Sup5JWkPkpoUS20vSOj7iUpS3uzRuaZJaZDE7PFY" +
    "hpmkLKzRDFOvNQUU5CkeqaBY538QHjLBwM76YdlF97yTH4vRnnujFpNYpg5aiwEjvDGZ" +
    "uf3K/o5RnEG6Z1SRonuF5E7y13J3wQ/hByk8gpAYaRO8mpm2QNjaBBtk8x6rHTWSCYX0" +
    "pQ==");

if (!Rsa.IsModulusSupported(2048))
    throw new NotSupportedException("Enable RSA-2048 in the native build.");
if (!Rsa.IsExponentInFipsRange(exponent) || Rsa.IsExponentInFipsRange([1, 0, 0]))
    throw new CryptographicException("Expected 65537 to pass and 65536 to fail.");

const DigestAlgorithm hash = DigestAlgorithm.Sha256;
byte[] digest = new byte[Digest.GetSize(hash)];
Digest.Compute(hash, "Test"u8, digest);
if (!Rsa.VerifyV15Digest(hash, modulus, exponent, digest, v15))
    throw new CryptographicException("PKCS #1 v1.5 verification failed.");
if (!Rsa.VerifyPssDigest(hash, hash, 32, modulus, exponent, digest, pss))
    throw new CryptographicException("PSS verification failed.");

// Inspect the two test encodings after verification.
byte[] encoded = new byte[modulus.Length];
byte[] recovered = new byte[modulus.Length];
Rsa.EncodeV15Digest(hash, digest, encoded);
Rsa.RawPublic(modulus, exponent, v15, recovered);
if (!recovered.AsSpan().SequenceEqual(encoded))
    throw new CryptographicException("Unexpected v1.5 encoding.");

byte[] salt = Convert.FromHexString(
    "9b0ed64f308ed97fc9f1456a17aacb2eedba98a6ff721b4e8d504b0d0ad49a52");
Rsa.EncodePssDigest(hash, hash, digest, salt, encoded);
Rsa.RawPublic(modulus, exponent, pss, recovered);
if (!recovered.AsSpan().SequenceEqual(encoded))
    throw new CryptographicException("Unexpected PSS encoding.");

using var key = Rsa.PreparePublicKey(modulus, exponent);
if (key.PublicWork != 52)
    throw new InvalidOperationException("Unexpected public work for exponent 65537.");
if (!key.VerifyV15Digest(hash, digest, v15) ||
    !key.VerifyPssDigest(hash, hash, 32, digest, pss))
    throw new CryptographicException("Prepared-key verification failed.");

digest[0] ^= 1;
if (Rsa.VerifyV15Digest(hash, modulus, exponent, digest, v15))
    throw new CryptographicException("v1.5 accepted the changed digest.");
if (Rsa.VerifyPssDigest(hash, hash, 32, modulus, exponent, digest, pss))
    throw new CryptographicException("PSS accepted the changed digest.");
if (key.VerifyV15Digest(hash, digest, v15) ||
    key.VerifyPssDigest(hash, hash, 32, digest, pss))
    throw new CryptographicException("Prepared key accepted a changed digest.");

// Restore the original test digest and reuse the same key.
digest[0] ^= 1;
if (!key.VerifyV15Digest(hash, digest, v15) ||
    !key.VerifyPssDigest(hash, hash, 32, digest, pss))
    throw new CryptographicException("Prepared key failed after a rejected digest.");
Console.WriteLine("RSA-2048: both encodings match");
Console.WriteLine($"Prepared key: {key.PublicWork} public work units");
```

## Interpret the result

The first line confirms that the test encodings match. The verification
methods return `false` on a mismatch. Reject the message in that case.
An unavailable operation raises `NotSupportedException`.

`RawPublic` computes the public operation on a full-width representative.
It writes the recovered bytes into a separate buffer and returns the number
of bytes written. Inspecting those bytes helps when testing a hardware
signer. The encoders each fill a buffer exactly as long as the modulus.
Reproducing the PSS test encoding requires the original salt. Ordinary PSS
verification needs only its length. Use fresh random salt for signing.

## Reuse a public key

If one issuer signs many records, call `Rsa.PreparePublicKey` once and use
the returned key for each record. It copies the modulus and exponent, so
the caller can reuse the original arrays immediately. Each verification
reuses the same scratch space. Calls on a single key run one at a time.
The `using` declaration clears and releases that storage at the end of
the scope, including when an exception interrupts verification.

The second line reads `Prepared key: 52 public work units`. For the
three-byte exponent 65537, `PublicWork` counts the arithmetic for one
public operation. The verifier budgets separately for the complete
signature check. A failed signature leaves the key ready for the next record.

## Supply your own public key

Pass the unsigned big-endian modulus and exponent from `RSA.ExportParameters(false)`
or read a PKCS #1 public key with [`Der.ReadRsaPublic`](/dotnet/der/).
Authenticate the key's origin before relying on a signature. The width check
reports build support, and the range check tests only the exponent.
