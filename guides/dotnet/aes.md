<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt and decrypt AES blocks in .NET

When a file format specifies AES-128 in cipher block chaining (CBC) mode,
the first block depends on a 16-byte initialization vector (IV). The next
block depends on the previous ciphertext. Keep one `Cipher` for the message
so the second call to `Update` picks up where the first ended.

CBC protects confidentiality. For a new format, choose
[authenticated encryption](/dotnet/aead/). When a protocol specifies a
[message authentication code](/dotnet/mac/), check it over the prescribed
bytes before accepting the plaintext.

## Check two blocks against a published answer

Run this with the [.NET console project](/dotnet/examples/).
The key, IV and first two blocks come from
[NIST SP 800-38A, Appendix F.2](https://doi.org/10.6028/NIST.SP.800-38A).
`Update` overwrites its input, so the example keeps an untouched copy of
the plaintext. `AsSpan` lets it process one block at a time in the same array.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

const BlockCipherMode mode = BlockCipherMode.AesCbc;
byte[] key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
byte[] iv = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
byte[] plain = Convert.FromHexString(
    "6BC1BEE22E409F96E93D7E117393172A" +
    "AE2D8A571E03AC9C9EB76FAC45AF8E51");
byte[] expected = Convert.FromHexString(
    "7649ABAC8119B246CEE98E9B12E9197D" +
    "5086CB9B507219EE95DB113A917678B2");

foreach (var direction in Enum.GetValues<CipherDirection>())
    if (!Cipher.IsAvailable(mode, direction, key.Length))
        throw new NotSupportedException($"Build lacks AES-128-CBC {direction}");

byte[] data = plain.AsSpan().ToArray();
using (var enc = new Cipher(mode, CipherDirection.Encrypt, key))
{
    enc.SetIv(iv);
    enc.Update(data.AsSpan(0, 16));
    enc.Update(data.AsSpan(16));
    if (!data.AsSpan().SequenceEqual(expected))
        throw new InvalidOperationException("CBC chaining differs from the published answer.");
    Console.WriteLine(Convert.ToHexString(data.AsSpan(0, 16)));
    Console.WriteLine(Convert.ToHexString(data.AsSpan(16)));

    enc.SetIv(iv);  // Replay this test vector from the start.
    plain.CopyTo(data, 0);
    enc.Update(data);
    if (!data.AsSpan().SequenceEqual(expected))
        throw new InvalidOperationException("Restarted CBC output differs.");
}

using (var dec = new Cipher(mode, CipherDirection.Decrypt, key))
{
    dec.SetIv(iv);
    dec.Update(data);
}
if (!data.AsSpan().SequenceEqual(plain))
    throw new InvalidOperationException("CBC decryption failed.");
```

The lines begin with `7649ABAC` and `5086CB9B`. If only the first matches,
check whether you called `SetIv` between blocks. That call starts a new
message. Here it replays a test. For real CBC encryption generate a fresh,
unpredictable 16-byte IV for each message and retain it for decryption.

## Choose a mode and key size

AES always uses 16-byte blocks. The fixed modes use the key size selected
when building the library. To choose among 16, 24 and 32-byte keys at
runtime, use `AesDynamicCbc` or `AesDynamicBlock` and check the enabled
widths with `Cipher.IsAvailable`.

- `AesCbc` and `AesDynamicCbc` require whole blocks on every update. Apply
  the padding required by the file format yourself.
- `AesEcb` and `AesDynamicBlock` take exactly one block and no IV. Use
  them when a specification calls for the AES block operation.
- `AesCtr` and `AesOfb` accept arbitrary byte counts. Pass a 16-byte
  initial counter or IV to `SetIv`. Under one key, keep CTR ranges
  disjoint and give each OFB message a unique IV.

## Handle rejected inputs

A short IV or partial CBC block raises `ArgumentException`. A missing IV
or exhausted counter raises `InvalidOperationException`. The `using` blocks
dispose of both native key schedules, even on an exception. Your code
owns the original key array. Clear sensitive keys after their last use.
