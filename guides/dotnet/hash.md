<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Hash data with SHA-2 and BLAKE2 in .NET

To hash a file as it arrives, keep one `IncrementalDigest` open and call
`AppendData` for each read. A different buffer size yields the same digest
as long as you pass the same bytes in the same order. On a short read,
pass only the part you filled, such as `buffer.AsSpan(0, count)`.

Compare the digest with a value from a trusted source. If someone can
replace both the file and its checksum, that comparison proves little.
For messages between parties with a shared secret, use a
[message authentication code](/dotnet/mac/) to check authenticity.

## Hash the same three bytes two ways

Run this in the [.NET console project](/dotnet/examples/). The program
hashes the UTF-8 bytes of `abc` in one call, then feeds `a` and `bc`
to a stream. Both SHA results must match the expected digest for the
same three bytes. The BLAKE2 checks use two output lengths and a
keyed example.

SHA-1 is deprecated, so .NET reports `TCDEP001`, which the program suppresses.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCDEP001 // SHA-1 is deprecated.

static void Check(IncrementalDigest hash, string name, string expected)
{
    hash.AppendData("a"u8);
    hash.AppendData("bc"u8);
    byte[] output = new byte[hash.HashLengthInBytes];
    int written = hash.Finish(output);
    string actual = Convert.ToHexString(output.AsSpan(0, written));
    if (actual != expected)
        throw new InvalidOperationException($"{name} mismatch.");
    Console.WriteLine($"{name} {actual}");
}

static void CheckSha(DigestAlgorithm algorithm, string expected)
{
    int size = Digest.GetSize(algorithm);
    if (size == 0 || IncrementalDigest.GetSize(algorithm) == 0)
        throw new NotSupportedException($"Enable both forms of {algorithm}.");
    byte[] output = new byte[size];
    int written = Digest.Compute(algorithm, "abc"u8, output);
    if (Convert.ToHexString(output.AsSpan(0, written)) != expected)
        throw new InvalidOperationException($"{algorithm} one-shot mismatch.");

    using var sha = new IncrementalDigest(algorithm);
    Check(sha, algorithm.ToString(), expected);
}

CheckSha(DigestAlgorithm.Sha256,
    "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
CheckSha(DigestAlgorithm.Sha224,
    "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7");
CheckSha(DigestAlgorithm.Sha384,
    "CB00753F45A35E8BB5A03D699AC65007272C32AB0EDED1631A8B605A43FF5BED" +
    "8086072BA1E7CC2358BAECA134C825A7");
CheckSha(DigestAlgorithm.Sha512,
    "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A" +
    "2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F");
CheckSha(DigestAlgorithm.Sha1,
    "A9993E364706816ABA3E25717850C26C9CD0D89D");

if (!IncrementalDigest.IsSupported(Blake2Algorithm.Blake2s) ||
    !IncrementalDigest.IsSupported(Blake2Algorithm.Blake2b))
    throw new NotSupportedException("Enable BLAKE2s and BLAKE2b.");

using (var blake = new IncrementalDigest(Blake2Algorithm.Blake2s, 32))
    Check(blake, "BLAKE2s-256",
        "508C5E8C327C14E2E1A72BA34EEB452F37458B209ED63A294D999B4C86675982");
using (var blake = new IncrementalDigest(Blake2Algorithm.Blake2s, 16))
    Check(blake, "BLAKE2s-128", "AA4938119B1DC7B87CBAD0FFD200D0AE");
using (var blake = new IncrementalDigest(Blake2Algorithm.Blake2b, 32, "key"u8))
    Check(blake, "Keyed BLAKE2b-256",
        "0330531D097355A3F72E80D55C1245CCF79F1704431C6E3887938320442C23C0");
```

Each byte prints as two hexadecimal digits. The SHA-256 line has 64
digits and the SHA-512 line has 128. Keep the original bytes when
another API expects a binary digest.

## Choose the algorithm and output length

The 20-byte SHA-1 case covers legacy data. Use SHA-256 or another
SHA-2 variant for new checks. The three ASCII bytes `key` make the
keyed test reproducible. Keep real authentication keys secret.

`DigestAlgorithm.Sha224`, `Sha256`, `Sha384` and `Sha512` produce 28, 32,
48 and 64 bytes respectively. When the entire message is available,
`Digest.Compute(DigestAlgorithm.Sha256, input, output)` writes directly
to a destination span. Check `Digest.GetSize` for that operation and
`IncrementalDigest.GetSize` for streaming. Zero means the build omits it.

BLAKE2 includes the requested digest length in the calculation. To get
16 bytes from BLAKE2s, pass `16` to the constructor. Taking the first
16 bytes of a 32-byte digest gives a different answer. BLAKE2s accepts
1 to 32 output bytes and BLAKE2b accepts 1 to 64. The optional third
argument selects [keyed BLAKE2](https://www.rfc-editor.org/rfc/rfc7693.html#section-2.5).
Use up to 32 key bytes for BLAKE2s or 64 for BLAKE2b. An empty key selects
ordinary hashing. Invalid lengths raise `ArgumentException`.

## Finish once per message

A short destination makes `Finish` throw `ArgumentException`. If you
expect to retry, `TryFinish(output, out int written)` returns `false`
and sets `written` to zero. Pass a larger buffer to the same instance.
Successful finalization releases the workspace. Further updates throw
`ObjectDisposedException`. The `using` blocks also clean up if an
exception interrupts a read.
