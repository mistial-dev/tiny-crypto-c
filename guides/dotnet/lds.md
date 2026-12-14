<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check LDS data group hashes in .NET

A Logical Data Structure (LDS) Security Object lists the digest for each
data group the issuer covered. If a reader delivers a group in pieces,
pass them to the hash check in the order they arrived. The check computes
one digest over the whole group.

This synthetic object uses SHA-256. Group 1 contains the three bytes
`abc`. Group 16 has a digest for zero bytes. Group 2 has no entry.
The last two cases matter when you decide whether a document contains
all the groups your application requires.

## Read the object and check a group

Use the [full .NET build](/dotnet/examples/). Give `ReadContent`
a separate buffer as large as the encoded OCTET STRING. Keep both
the input and this buffer unchanged while using the returned spans.

The program reads the same 98-byte object twice. First it reads the
object directly in DER. Then it simulates fragmented CMS content by
putting the first 20 bytes in one OCTET STRING and the remaining
78 bytes in another. The outer tag `24` tells the reader to join them.
These two fragments carry the hash list. The pieces `a` and `bc` carry
the actual group data.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] der = Convert.FromHexString(
    "3060020100300B0609608648016503040201304E30250201010420BA7816BF8F" +
    "01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD3025020110" +
    "0420E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852" +
    "B855");
byte[] octets = [0x24, 102, 0x04, 20, .. der[..20], 0x04, 78, .. der[20..]];
var limits = new ParseLimits(512, 512, 64, 8, 10_000);
var obj = LdsSecurityObject.Read(der, limits);
if (obj.Version != 0 || obj.Algorithm != DigestAlgorithm.Sha256 || obj.Groups != 0x8001)
    throw new InvalidOperationException("Unexpected group list.");
var joined = LdsSecurityObject.ReadContent(octets, new byte[octets.Length], limits);
if (!joined.Encoded.SequenceEqual(der))
    throw new InvalidOperationException("Unexpected content after joining the fragments.");

if (obj.FindHash(1, limits).Length != 32 || !obj.FindHash(2, limits).IsEmpty)
    throw new InvalidOperationException("Unexpected digest entries.");

ReadOnlyMemory<byte>[] parts = ["a"u8.ToArray(), "bc"u8.ToArray()];
if (joined.CheckHash(1, parts, limits) != true)
    throw new InvalidOperationException("Group 1 absent or changed.");
Array.Reverse(parts);
if (obj.CheckHash(1, parts, limits) != false)
    throw new InvalidOperationException("Expected a mismatch.");
if (obj.CheckHash(2, parts, limits) != null)
    throw new InvalidOperationException("Unexpected group 2.");
if (obj.CheckHash(16, [], limits) != true)
    throw new InvalidOperationException("Expected the digest of empty input.");

try
{
    obj.FindHash(1, limits with { Work = 0 });
    throw new InvalidOperationException("Lookup succeeded with no work budget.");
}
catch (OverflowException)
{
    // Without a budget the reader cannot scan the digest list.
}
Console.WriteLine("LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty");
```

## Interpret the comparisons

The program prints `LDS: group 1 matches, reversed parts differ, group 2 absent, group 16 empty`.

The `Groups` mask sets bit `n - 1` for group `n`. Here `0x8001` marks
groups 1 and 16. `FindHash` returns a borrowed digest or an empty span
for an absent group. `CheckHash` returns a nullable Boolean. The values
`true`, `false` and `null` mean match, mismatch and absent, respectively.

Each call starts with the configured work budget. A zero budget raises
`OverflowException`. Limit the segment count to the smaller of
`MaxElements` and `LdsSecurityObject.MaxParts` (128).

Reversing the two pieces of group 1 produces `bca`, so the comparison
finishes with a mismatch. Group 16 matches an empty sequence of pieces.
For group 2 there is no expected digest to compare. Require a positive
match for each mandatory group.

## Use the right bytes

For a real document, authenticate the [CMS signed content](/dotnet/cms/)
and validate the signer before trusting this list. Anyone can construct
an unsigned list like the one above. Use the original bytes that the
document profile assigns to each group. Decoding a field and re-encoding
its value can change the bytes covered by the digest.

The reader accepts versions 0 and 1 with 2 to 16 distinct groups numbered
1 through 16. Version 1 also records the LDS and Unicode versions.
