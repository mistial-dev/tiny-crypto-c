<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive a record key

Suppose two devices share a secret and need the same 32-byte record key.
The format tells you which derivation to use. A mismatch in the method,
the order of fields or the units of a length produces different keys.

- **Single-step derivation (SSKDF)** takes the shared secret and extra
  information specified by the protocol. Here SHA-256 hashes a four-byte
  counter starting at one, then the secret, then the ASCII bytes of `v1`.
- **Key-based derivation (KBKDF)** starts with a key already suitable for
  a message authentication code. Here we use [HMAC-SHA-256](/dotnet/mac/)
  with the label `record` and the context `v1`.

## Encode the purpose and length

The KBKDF helper takes a **byte count** of 32. It writes the length in
**bits**, so the last four bytes encode 256. The 13 bytes of fixed input
are `72 65 63 6f 72 64` (record), `00` (separator), `76 31` (v1), and
`00 00 01 00` (length). Rebuild this input if you change the output size.

The three KBKDF modes differ in what goes before those bytes.

1. **Counter** puts the first counter value `00 00 00 01` at the front.
2. **Feedback** starts with a 32-byte initialization vector (IV). An
   additional block would use the previous output block in its place.
3. **Double pipeline** first computes an HMAC of the fixed input. It
   prefixes that result to the fixed input and computes a second HMAC.

The last two examples omit the optional counter. Both devices must agree
on its presence, width and position.

## Check four results

The test uses public bytes `00` through `1f` for both input roles so the
effect of each method is visible. It uses an all-zero test IV. Print
only these public test results. In an application use the secret, IV and
method your protocol specifies and erase key material after use.

Use the [full .NET build](/dotnet/examples/). The empty span before
the counter places the counter at the start of the input.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = new byte[32];
for (int i = 0; i < key.Length; ++i)
    key[i] = (byte)i;
byte[] output = new byte[32];
const MacAlgorithm mac = MacAlgorithm.HmacSha256;
try
{
    Sskdf.Derive(DigestAlgorithm.Sha256, key, "v1"u8, output);
    Console.WriteLine(Convert.ToHexString(output).ToLowerInvariant());
    byte[] data = new byte[Kbkdf.GetFixedInputSize("record"u8.Length, "v1"u8.Length)];
    Kbkdf.WriteFixedInput("record"u8, "v1"u8, output.Length, data);
    Kbkdf.DeriveCounter(mac, key, ReadOnlySpan<byte>.Empty, data, output);
    Console.WriteLine(Convert.ToHexString(output).ToLowerInvariant());
    Kbkdf.DeriveFeedback(mac, key, new byte[32], data, output);
    Console.WriteLine(Convert.ToHexString(output).ToLowerInvariant());
    Kbkdf.DerivePipeline(mac, key, data, output);
    Console.WriteLine(Convert.ToHexString(output).ToLowerInvariant());
}
finally
{
    CryptographicOperations.ZeroMemory(output);
    CryptographicOperations.ZeroMemory(key);
}
```

The lines are SSKDF, counter, feedback and double pipeline, in that order.

```text
b0f2f3c75f3d1ba73c52f0e598fac243269d1098c15e2a502ef8704dc8cd5e04
560680ec2f5add92882e40250841e2a03552e179ae2edc78bea1051f49a30396
5eebc7fa04241ea94d43decd6e154a827d5454ef494cd84875bd03bfce4f1db9
762399daaffb41147eec29497f97178f5fb77155e95490de6a4443fd7fc83c46
```

If the first line matches and all three KBKDF lines differ, compare the
13 fixed bytes first. Check for an extra string terminator or a length
encoded in bytes. If only feedback differs, compare the IV.

For password input see [PBKDF2](/dotnet/pbkdf2/). For a protocol with
separate extraction and expansion stages see [HKDF](/dotnet/hkdf/).
