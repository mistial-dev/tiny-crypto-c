<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Compare LDS data-group hashes in .NET

`LdsSecurityObject.Read` decodes the DER object and returns borrowed spans.
`CheckHash` accepts one or more byte segments in wire order. Its nullable
Boolean distinguishes a match, a mismatch and a missing group.

## Compare a segmented group

This [console example](/dotnet/examples/) builds a synthetic security object
with SHA-256 hashes for groups 1 and 16. The first hash covers `abc`. The
second covers an empty byte string.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] der = Convert.FromHexString(
    "3060020100300B0609608648016503040201304E30250201010420" +
    "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD" +
    "30250201100420" +
    "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855");
var limits = new ParseLimits(512, 512, 100, 12, 10_000);
var lds = LdsSecurityObject.Read(der, limits);
ReadOnlyMemory<byte>[] parts = ["a"u8.ToArray(), "bc"u8.ToArray()];
if (lds.CheckHash(1, parts, limits) != true)
    throw new InvalidOperationException("Group 1 missing or changed.");
Array.Reverse(parts);
if (lds.CheckHash(1, parts, limits) != false || lds.CheckHash(2, parts, limits) != null)
    throw new InvalidOperationException("Unexpected group status.");
```

## Require the right evidence

The first comparison joins `a` and `bc` in order. Reversing the parts hashes
`bca`, so group 1 returns `false`. Group 2 returns `null` because the object
has no hash for that group. Require `true` for every mandatory group.

An exhausted work budget raises `OverflowException`. Limit the number
of segments to the smaller of `MaxElements` and `LdsSecurityObject.MaxParts`
(128).

Keep the DER and group bytes unchanged through comparison. For real documents,
authenticate the [CMS signer and signed content](/dotnet/cms/) before trusting
any digest in the object.
