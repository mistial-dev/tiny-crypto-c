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

## Derive more than one block

A protocol asks for 65 bytes. Even SHA-512 produces only 64 per block.
With SHA-256 the library computes three blocks and takes the first byte
of the third. Pass one 65-byte destination. Two independent calls would
both start at counter one.

The test keeps the same public secret as above. SSKDF reads `v`, an
empty fragment and `1` in order on every block. This encodes `v1` without
a separator. KBKDF still uses label `record` and context `v1`, but its
length field now ends in `00 00 02 08` (520 bits).

Here every mode uses a 32-bit counter. Counter mode places it first.
Feedback and double pipeline place it between the iteration value and
the fixed input. For HMAC the initial feedback value is a zero-filled
buffer the size of one digest.

### Prepare the CMAC inputs

A participant who knows the key and can choose enough input bytes
could force a CMAC-derived block to a chosen value. The example follows
[NIST SP 800-108 Rev. 1, sections 4.1–4.3 and 6.7](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf).
To get `K(0)`, request one CMAC block in feedback mode with an empty IV
and no counter. Keep the 520-bit length field in the fixed input.

- **Counter** appends `K(0)` to the fixed input.
- **Feedback** starts with `K(0)` as the IV.
- **Double pipeline** uses the original fixed input and a counter.

The AES-256 example needs all three AES-CMAC derivation modes enabled
for 256-bit keys. Add these options to the full native build.

- `-DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256`
- `-DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256`
- `-DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256`

### Check the block boundaries

The three-key Triple DES example uses the first 24 key bytes and an
eight-byte CMAC block. Reserve Triple DES and SHA-1 for existing
protocols. The program prints only public test results.
Run this as a separate console program.

SHA-1 and TDEA are deprecated, so .NET reports `TCDEP001` and `TCDEP003`,
which the program suppresses.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCDEP001 // SHA-1 is deprecated.
#pragma warning disable TCDEP003 // TDEA is deprecated.

byte[] secret = new byte[32];
for (int i = 0; i < secret.Length; ++i)
    secret[i] = (byte)i;
byte[] output = new byte[65];
byte[] data = new byte[Kbkdf.GetFixedInputSize("record"u8.Length, "v1"u8.Length)];
Kbkdf.WriteFixedInput("record"u8, "v1"u8, output.Length, data);

(string Name, DigestAlgorithm Digest, MacAlgorithm Mac)[] hashes = [
    ("sha1", DigestAlgorithm.Sha1, MacAlgorithm.HmacSha1),
    ("sha224", DigestAlgorithm.Sha224, MacAlgorithm.HmacSha224),
    ("sha256", DigestAlgorithm.Sha256, MacAlgorithm.HmacSha256),
    ("sha384", DigestAlgorithm.Sha384, MacAlgorithm.HmacSha384),
    ("sha512", DigestAlgorithm.Sha512, MacAlgorithm.HmacSha512)
];
ReadOnlyMemory<byte>[] info = ["v"u8.ToArray(), default, "1"u8.ToArray()];
try
{
    foreach (var (name, digest, _) in hashes)
    {
        Sskdf.DeriveParts(digest, secret, info, output);
        Console.WriteLine($"sskdf-{name} {Convert.ToHexString(output)}");
    }
    foreach (var (name, digest, mac) in hashes)
    {
        byte[] zeroIv = new byte[Sskdf.GetSize(digest)];
        DeriveModes($"hmac-{name}", mac, secret, zeroIv, data);
    }
    DeriveCmac("aes256", MacAlgorithm.AesCmac, secret, 16);
    DeriveCmac("tdea3", MacAlgorithm.DesCmac, secret.AsSpan(0, 24), 8);
}
finally
{
    CryptographicOperations.ZeroMemory(output);
    CryptographicOperations.ZeroMemory(secret);
}

void DeriveModes(string label, MacAlgorithm algorithm, ReadOnlySpan<byte> key,
    ReadOnlySpan<byte> iv, ReadOnlySpan<byte> counterInput)
{
    const KbkdfCounterWidth width = KbkdfCounterWidth.Bits32;
    const KbkdfCounterLocation position = KbkdfCounterLocation.AfterIteration;
    Kbkdf.DeriveCounter(algorithm, key, default, counterInput, output, width);
    Console.WriteLine($"{label}-counter {Convert.ToHexString(output)}");
    Kbkdf.DeriveFeedback(algorithm, key, iv, data, output, width, position);
    Console.WriteLine($"{label}-feedback {Convert.ToHexString(output)}");
    Kbkdf.DerivePipeline(algorithm, key, data, output, width, position);
    Console.WriteLine($"{label}-pipeline {Convert.ToHexString(output)}");
}

void DeriveCmac(string label, MacAlgorithm algorithm, ReadOnlySpan<byte> key, int blockSize)
{
    byte[] counterInput = new byte[data.Length + blockSize];
    data.CopyTo(counterInput, 0);
    Span<byte> k0 = counterInput.AsSpan(data.Length);
    try
    {
        // One block with an empty IV and no counter gives CMAC(key, data).
        Kbkdf.DeriveFeedback(algorithm, key, default, data, k0);
        DeriveModes(label, algorithm, key, k0, counterInput);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(k0);
    }
}
```

Expect 26 lines, each with a label and 130 hex digits. If a SHA-256
result first differs at byte 33, check the second counter value
(`00 00 00 02`) and which bytes carry over from the first block.

`Sskdf.DeriveParts` accepts up to `Sskdf.MaxParts` (128) fragments.
Keep the input memory stable and separate from the output during the
call. The `k0` span points into the counter input, so clearing it also
clears the derived bytes appended to that array.
