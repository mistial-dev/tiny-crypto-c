<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive keys with HKDF in .NET

A client and server share a secret and need a separate key for each direction.
HKDF extracts a pseudorandom key (PRK) from the salt and the shared secret.
Each side expands that PRK twice, using a distinct label for each direction.
The client’s sending key then matches the server’s receiving key.

## Check the inputs and output

Run this program in the [.NET console project](/dotnet/examples/).
It checks the SHA-256 result from
[RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1).
It reuses the same inputs with four other hash functions, including SHA-1
for legacy protocols. Each line prints 42 bytes of output key material in
hex. These test inputs are public. Keep real keys out of logs.

SHA-1 is deprecated, so .NET reports `TCDEP001`, which the program suppresses.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCDEP001 // SHA-1 is deprecated.

byte[] salt = Convert.FromHexString("000102030405060708090A0B0C");
byte[] info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");
byte[] ikm = new byte[22];
Array.Fill(ikm, (byte)0x0b);
ReadOnlyMemory<byte>[] parts = [ikm.AsMemory(0, 7), ikm.AsMemory(7)];
DigestAlgorithm[] hashes = [DigestAlgorithm.Sha1, DigestAlgorithm.Sha224,
    DigestAlgorithm.Sha256, DigestAlgorithm.Sha384, DigestAlgorithm.Sha512];

try
{
    foreach (var hash in hashes)
        Check(hash);
}
finally
{
    CryptographicOperations.ZeroMemory(ikm);
}

void Check(DigestAlgorithm hash)
{
    int size = Hkdf.GetSize(hash, HkdfOperation.Extract);
    if (size == 0 || Hkdf.GetSize(hash, HkdfOperation.Expand) != size ||
        Hkdf.GetSize(hash, HkdfOperation.Derive) != size)
        throw new NotSupportedException($"Enable all HKDF operations for {hash}.");

    byte[] prk = new byte[size];
    byte[] output = new byte[42];
    byte[] scratch = new byte[Math.Max(size, output.Length)];
    try
    {
        Hkdf.Derive(hash, salt, ikm, info, output);
        Hkdf.Extract(hash, salt, ikm, prk);
        int written = Hkdf.ExtractParts(hash, salt, parts, scratch);
        if (!CryptographicOperations.FixedTimeEquals(prk, scratch.AsSpan(0, written)))
            throw new CryptographicException("Unexpected multipart extraction.");

        Span<byte> other = scratch.AsSpan(0, output.Length);
        Hkdf.Expand(hash, prk, info, other);
        if (!CryptographicOperations.FixedTimeEquals(output, other))
            throw new CryptographicException("Separate stages differ from Derive.");
        other.Clear();
        Hkdf.DeriveParts(hash, salt, parts, info, other);
        if (!CryptographicOperations.FixedTimeEquals(output, other))
            throw new CryptographicException("Unexpected multipart derivation.");
        if (hash == DigestAlgorithm.Sha256)
            CheckSha256(prk, output);
        Console.WriteLine($"{hash.ToString().ToLowerInvariant()} {Convert.ToHexString(output)}");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(prk);
        CryptographicOperations.ZeroMemory(output);
        CryptographicOperations.ZeroMemory(scratch);
    }
}

void CheckSha256(byte[] prk, byte[] output)
{
    const DigestAlgorithm hash = DigestAlgorithm.Sha256;
    byte[] expectedPrk = Convert.FromHexString(
        "077709362C2E32DF0DDC3F0DC47BBA6390B6C73BB50F9C3122EC844AD7C2B3E5");
    byte[] expected = Convert.FromHexString(
        "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C" +
        "5DB02D56ECC4C5BF34007208D5B887185865");
    if (!CryptographicOperations.FixedTimeEquals(prk, expectedPrk) ||
        !CryptographicOperations.FixedTimeEquals(output, expected))
        throw new CryptographicException("RFC 5869 check failed.");

    byte[] client = new byte[32];
    byte[] server = new byte[32];
    try
    {
        Hkdf.Expand(hash, prk, "example v1 client to server"u8, client);
        Hkdf.Expand(hash, prk, "example v1 server to client"u8, server);
        if (CryptographicOperations.FixedTimeEquals(client, server))
            throw new CryptographicException("Identical directional keys.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(client);
        CryptographicOperations.ZeroMemory(server);
    }

    try
    {
        Hkdf.Expand(hash, prk, info, Span<byte>.Empty);
        throw new InvalidOperationException("Accepted a zero-length output.");
    }
    catch (ArgumentException) { }
}
```

## Choose the right call

Use `Hkdf.Derive` for a single key. The native call clears the intermediate
PRK. When the protocol specifies several keys, call `Extract` once and
`Expand` for each purpose. Use the exact `info` bytes assigned to each
direction. Changing only the length gives a prefix of the longer output.

`ExtractParts` and `DeriveParts` read up to `Hkdf.MaxParts` (128) inputs
in order without inserting separators. Here `AsMemory` divides the test
secret at byte seven without copying it. Keep every input unchanged until
the call returns. Use separate storage for each output and clear the keys
in a `finally` block after their last use.

## Size the result and handle errors

`Hkdf.GetSize` reports the digest size for each operation. Zero means
the operation is unavailable and calling it throws `NotSupportedException`.
An empty salt selects the RFC default. `Extract` writes one digest and
returns its length. `Expand` needs a PRK at least that long.

`Derive` and `Expand` fill the entire output span. Slice larger buffers
to request between one byte and 255 digest lengths (8,160 bytes for
SHA-256). Invalid lengths and overlapping outputs raise `ArgumentException`.
