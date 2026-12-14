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

Run this in the [.NET console project](/dotnet/examples/). Each hash
receives the UTF-8 bytes of `a` and then `bc`. The program checks the
complete digests of `abc`, with no space or newline. Both algorithms
produce 32 bytes in this example.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

if (IncrementalDigest.GetSize(DigestAlgorithm.Sha256) != 32)
    throw new NotSupportedException("Build lacks streaming SHA-256.");
if (!IncrementalDigest.IsSupported(Blake2Algorithm.Blake2s))
    throw new NotSupportedException("Build lacks BLAKE2s.");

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

using (var sha = new IncrementalDigest(DigestAlgorithm.Sha256))
    Check(sha, "SHA-256",
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");

using (var blake = new IncrementalDigest(Blake2Algorithm.Blake2s, 32))
    Check(blake, "BLAKE2s-256",
        "508C5E8C327C14E2E1A72BA34EEB452F37458B209ED63A294D999B4C86675982");
```

Each line ends in 64 hexadecimal characters. Two digits represent each
byte. Keep the original bytes when another API expects a binary digest.

## Choose the algorithm and output length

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
