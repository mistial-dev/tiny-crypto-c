<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Generate random bytes in .NET

A deterministic random bit generator (DRBG) starts with a secret seed and
updates its state each time it produces bytes. By default, `Drbg` asks
the operating system for fresh randomness through `RandomNumberGenerator.Fill`.

Suppose you need 32 bytes for one challenge, then enough random data to
fill a 65,537-byte test buffer. A single request can produce up to 65,536
bytes. This example tries the larger buffer twice to show where that
limit applies.

## Generate a challenge and fill a larger buffer

Run this as `Program.cs` in the [full .NET example project](/dotnet/examples/).

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] challenge = new byte[32];
byte[] batch = new byte[65_537];
try
{
    using var rng = new Drbg(DrbgMechanism.Hmac, digest: DigestAlgorithm.Sha256,
        personalization: "reader demo"u8, predictionResistance: true);
    rng.Generate(challenge, additional: "challenge"u8, predictionResistance: true);
    Console.WriteLine($"Generated {challenge.Length} bytes");

    try
    {
        rng.Generate(batch);
        throw new InvalidOperationException("Expected a size limit.");
    }
    catch (OverflowException)
    {
        Console.WriteLine("Single request too large");
    }

    rng.Reseed(additional: "next batch"u8);
    rng.Fill(batch);
    Console.WriteLine($"Filled {batch.Length} bytes");
}
finally
{
    CryptographicOperations.ZeroMemory(challenge);
    CryptographicOperations.ZeroMemory(batch);
}
```

Expect `Generated 32 bytes`, `Single request too large` and
`Filled 65537 bytes`. The rejected call leaves the buffer and generator
unchanged. `Fill` splits the work into two requests. It takes no extra
input. Choose `Generate` when an individual request needs a label or a
fresh seed.

The `using` declaration calls `Dispose` to wipe and free the generator's
state when the block ends. The output arrays belong to you. Clear them
after their last use, including when an exception interrupts processing.

## Choose the mechanism

| Mechanism | Arguments to `new Drbg(...)` |
| --- | --- |
| HMAC_DRBG, the default | `DrbgMechanism.Hmac, digest: DigestAlgorithm.Sha256` |
| Hash_DRBG | `DrbgMechanism.Hash, digest: DigestAlgorithm.Sha256` |
| CTR_DRBG | `DrbgMechanism.Ctr, aesKeyBytes: 32, derivationFunction: true` |

Hash and HMAC accept the enabled SHA digests from `DigestAlgorithm.Sha1`
through `DigestAlgorithm.Sha512`. CTR uses AES with a 16-, 24- or 32-byte key.
Leave `nonce` empty so the generator draws it when required. With CTR
derivation disabled, omit the nonce and use exactly the key length plus 16
bytes of entropy. That same size caps each personalization or additional input.

## Decide when to reseed

`personalization` labels the generator when you create it. `additional`
applies to a single request. Both labels can be public. The OS supplies
the secret seed.

`Reseed()` draws fresh entropy immediately. To request a reseed just before
a particular output, enable `predictionResistance: true` in the constructor
and pass it again to `Generate`, as the example does. The constructor's
`reseedInterval` counts requests, including each chunk of a large fill.
Zero selects the native default for both `reseedInterval` and `entropyBytes`.

If you supply a `DrbgEntropy` delegate, fill the complete span and return
the number of bytes written. Keep the delegate independent of the generator.
A short write or callback exception causes `CryptographicException`. Discard
the output on any failure. A disabled mechanism raises `NotSupportedException`.
