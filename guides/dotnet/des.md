<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read legacy DES and Triple DES records in .NET

Use DES and Triple DES (3DES or TDEA) to reproduce old test vectors or
read existing records. [NIST withdrew the Triple DES recommendation](https://csrc.nist.gov/pubs/sp/800/67/r2/final).
Choose [authenticated encryption](/dotnet/aead/) for new data.
For a legacy protocol with a [message authentication code](/dotnet/mac/),
verify the specified bytes before accepting the plaintext.

The length of the key selects the cipher. Pass 8 bytes for DES, 16 bytes
for two-key TDEA or 24 bytes for three-key TDEA. Preserve the order of
the keys from the original format. Each version uses 8-byte blocks.

## Check a single block and a chained record

Run this in the [.NET console project](/dotnet/examples/). The first
check isolates the DES block operation using electronic codebook (ECB)
mode. The second uses three-key cipher block chaining (CBC). The space
after `time` completes the second block. `Update` changes the supplied
array, so the example saves the ciphertext before decrypting it.

```csharp
using System;
using System.Text;
using OpenPhysical.TinyCryptoNet;
using Mode = OpenPhysical.TinyCryptoNet.BlockCipherMode;

byte[] single = Convert.FromHexString("133457799BBCDFF1");
byte[] block = Convert.FromHexString("0123456789ABCDEF");
byte[] triple = Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
byte[] iv = Convert.FromHexString("1234567890ABCDEF");
byte[] plain = Encoding.ASCII.GetBytes("Now is the time ");
byte[] expected = Convert.FromHexString("F3C0FF026C023089656FBB169DEF7EDB");

foreach (var (mode, key) in new[] { (Mode.DesEcb, single), (Mode.DesCbc, triple) })
    foreach (var direction in Enum.GetValues<CipherDirection>())
        if (!Cipher.IsAvailable(mode, direction, key.Length))
            throw new NotSupportedException($"Build lacks {mode} {direction}");

byte[] result = block.AsSpan().ToArray();
using (var enc = new Cipher(Mode.DesEcb, CipherDirection.Encrypt, single))
    enc.Update(result);
if (!result.AsSpan().SequenceEqual(Convert.FromHexString("85E813540F0AB405")))
    throw new InvalidOperationException("DES block mismatch.");
Console.WriteLine(Convert.ToHexString(result));
using (var dec = new Cipher(Mode.DesEcb, CipherDirection.Decrypt, single))
    dec.Update(result);
if (!result.AsSpan().SequenceEqual(block))
    throw new InvalidOperationException("DES decryption failed.");

byte[] record = plain.AsSpan().ToArray();
using (var enc = new Cipher(Mode.DesCbc, CipherDirection.Encrypt, triple))
{
    enc.SetIv(iv);
    enc.Update(record.AsSpan(0, 8));
    enc.Update(record.AsSpan(8));
}
if (!record.AsSpan().SequenceEqual(expected))
    throw new InvalidOperationException("Three-key CBC mismatch.");
Console.WriteLine(Convert.ToHexString(record));

byte[] recovered = record.AsSpan().ToArray();
using (var dec = new Cipher(Mode.DesCbc, CipherDirection.Decrypt, triple))
{
    dec.SetIv(iv);
    dec.Update(recovered);
    dec.SetIv(iv);  // Read the same record again, this time in two pieces.
    dec.Update(record.AsSpan(0, 8));
    dec.Update(record.AsSpan(8));
}
if (!recovered.AsSpan().SequenceEqual(plain) || !record.AsSpan().SequenceEqual(plain))
    throw new InvalidOperationException("Three-key CBC decryption failed.");
Console.WriteLine(Encoding.ASCII.GetString(recovered));
```

Expect `85E813540F0AB405` on the first line and
`F3C0FF026C023089656FBB169DEF7EDB` on the second. The third line shows
the recovered text. If only the first decrypted CBC block differs, check
the 8-byte initialization vector (IV). The second block uses the first
ciphertext block in place of the IV.

## Match the record format

Select a `BlockCipherMode` when constructing the cipher. `SetIv` starts
a new record with its IV or initial counter. Keep `using` around each
cipher so it clears the native key schedule on exit.

- `DesEcb` takes one 8-byte block and no IV. `DesCbc` takes multiples of
  eight bytes with no automatic padding. `DesCbcInverse` uses the inverse
  block operation inside CBC. For ordinary CBC decryption, keep `DesCbc`
  and select `CipherDirection.Decrypt`.
- `DesCtr`, `DesOfb` and `DesCfb8` accept byte chunks. Pass the format's
  8-byte initial counter for CTR or its IV for the feedback modes.
- `DesCfb64` accepts a short final segment. Call `SetIv` to start
  another record before supplying more input.
- `DesCfb1` processes bits most significant first. With a two-byte array,
  `cipher.UpdateBits(data, 9)` changes the first nine bits and preserves
  the remaining seven.

An incorrect IV length, partial CBC block or invalid bit count raises
`ArgumentException`. A missing IV, exhausted counter or update after a
short CFB64 segment raises `InvalidOperationException`.
