<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read legacy MD5 checksums in .NET

Use `DigestAlgorithm.Md5` to reproduce a checksum in an existing file format.
MD5 collisions make this value unsuitable for authenticating software or
identifying trusted content. Check the file's signature separately.

## Compare a known checksum

The [.NET example project](/dotnet/examples/) uses the full profile. In a
smaller native build, check for MD5 support before allocating the digest.

MD5 is deprecated, so .NET reports `TCDEP002`, which the program suppresses.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCDEP002 // MD5 is deprecated.

const DigestAlgorithm algorithm = DigestAlgorithm.Md5;
int size = Digest.GetSize(algorithm);
if (size == 0)
    throw new NotSupportedException("This file format requires MD5.");
Span<byte> actual = new byte[size];
int written = Digest.Compute(algorithm, "abc"u8, actual);
byte[] expected = Convert.FromHexString("900150983CD24FB0D6963F7D28E17F72");
if (!actual[..written].SequenceEqual(expected))
    throw new InvalidOperationException("Legacy checksum mismatch.");
```

## Preserve the file bytes

The input is the three bytes `61 62 63`. Even a trailing newline would
produce a different checksum. The digest contains 16 binary bytes.
Its hex representation uses 32 characters.
Decode the stored hex before comparing. Text decoding or newline conversion
changes the input. Use the exact bytes covered by the file format, including
any required header.

A disabled MD5 operation raises `NotSupportedException` from `Compute`. Report
that separately from a checksum mismatch so callers can identify a
[build configuration](/configuration/) issue.
