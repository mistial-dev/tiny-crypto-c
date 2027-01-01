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

The last check reads a two-key 3DES record. Its key is the 16 bytes
`0123456789abcdef23456789abcdef01`. The cipher uses the first eight
bytes again for the third DES step. With the same IV and text, this
produces `134b98f8eeb3f6079f1a82e0640d5f2f`. Both CBC records are 16
bytes long. Use the key format to choose between them.

The single-block check uses one-key DES. The native library needs the
[`TC_FOOTGUN_SINGLE_DES` switch](/footguns-dotnet/#one-key-des), which is off
by default because exhaustive search recovers a 56-bit key. Leave it off
unless a card or device protocol requires DES. Add `-DTINY_CRYPTO_FOOTGUN_SINGLE_DES=ON` to the CMake configure command and rebuild.
TDEA is deprecated, so .NET reports `TCDEP003`, which these programs
suppress.

```csharp
using System;
using System.Text;
using OpenPhysical.TinyCryptoNet;
using Mode = OpenPhysical.TinyCryptoNet.BlockCipherMode;

#pragma warning disable TCDEP003 // TDEA is deprecated.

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

byte[] twoKey = Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01");
byte[] twoKeyRecord = Convert.FromHexString("134B98F8EEB3F6079F1A82E0640D5F2F");
using (var dec = new Cipher(Mode.DesCbc, CipherDirection.Decrypt, twoKey))
{
    dec.SetIv(iv);
    dec.Update(twoKeyRecord);
}
if (!twoKeyRecord.AsSpan().SequenceEqual(plain))
    throw new InvalidOperationException("Two-key CBC decryption failed.");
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

## Check feedback widths and partial records

An old record format may label a mode “CFB” without specifying its
feedback width. CFB1 feeds back one bit at a time, CFB8 one byte and
CFB64 eight bytes. The width changes the output. Compare a known record
with the expected bytes before selecting a mode.

Run this as a second console program. It starts with the first 13 bits
of `No` under the three-key TDEA test key. Those bits occupy two bytes.
`UpdateBits` must preserve the low three bits of the second byte because
they belong to the surrounding record.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;
using Mode = OpenPhysical.TinyCryptoNet.BlockCipherMode;

#pragma warning disable TCDEP003 // TDEA is deprecated.

byte[] key = Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
byte[] iv = Convert.FromHexString("1234567890ABCDEF");
byte[] message = "Now is the time "u8.ToArray();

byte[] packed = message.AsSpan(0, 2).ToArray();
using (var enc = new Cipher(Mode.DesCfb1, CipherDirection.Encrypt, key))
{
    enc.SetIv(iv);
    enc.UpdateBits(packed, 13);
}
if (Convert.ToHexString(packed) != "D9E7" || (packed[1] & 7) != (message[1] & 7))
    throw new InvalidOperationException("CFB1 data or spare bits changed unexpectedly.");
Console.WriteLine($"DesCfb1 {Convert.ToHexString(packed)}");
using (var dec = new Cipher(Mode.DesCfb1, CipherDirection.Decrypt, key))
{
    dec.SetIv(iv);
    dec.UpdateBits(packed, 13);
}
if (!packed.AsSpan().SequenceEqual(message.AsSpan(0, 2)))
    throw new InvalidOperationException("CFB1 decryption failed.");

void Check(Mode mode, int length, int split, string expected)
{
    byte[] data = message.AsSpan(0, length).ToArray();
    using (var enc = new Cipher(mode, CipherDirection.Encrypt, key))
    {
        enc.SetIv(iv);
        enc.Update(data.AsSpan(0, split));
        enc.Update(data.AsSpan(split));
        if (mode == Mode.DesCfb64)
        {
            bool ended = false;
            try { enc.Update(new byte[1]); }
            catch (InvalidOperationException) { ended = true; }
            if (!ended)
                throw new InvalidOperationException("CFB64 continued after the final segment.");
        }
    }
    string result = Convert.ToHexString(data);
    if (result != expected)
        throw new InvalidOperationException($"{mode} ciphertext mismatch.");
    using (var dec = new Cipher(mode, CipherDirection.Decrypt, key))
    {
        dec.SetIv(iv);
        dec.Update(data);
    }
    if (!data.AsSpan().SequenceEqual(message.AsSpan(0, length)))
        throw new InvalidOperationException($"{mode} decryption failed.");
    Console.WriteLine($"{mode} {result}");
}

Check(Mode.DesCfb8, 16, 3, "EE9B04FFCACEC80670606800FA2EE5DF");
Check(Mode.DesCfb64, 13, 8, "EE7EC75C1A101301C4AB2F1046");
Check(Mode.DesCtr, 16, 3, "EE7EC75C1A101301E26ACE7F78596747");
Check(Mode.DesOfb, 16, 3, "EE7EC75C1A1013019A8A610002668E07");
Check(Mode.DesCbcInverse, 16, 8, "FF421B4BB38E2B327D1291BCFBDC2734");
```

CFB64, CTR and OFB start with the same eight bytes, `EE7EC75C1A101301`.
The three modes begin this test by encrypting the same initial value.
Their next blocks differ because CFB64 feeds back ciphertext, CTR
advances a big-endian counter and OFB feeds back the previous stream
block. A one-block test would miss that distinction.

The CFB64 example sends eight bytes followed by five. If you receive a
record in shorter reads, buffer them until you have eight bytes or reach
the record's end. Both inverse CBC updates require complete blocks.
