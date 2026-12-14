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
    try
    {
        enc.Update(data.AsSpan(0, 15));
        throw new InvalidOperationException("CBC accepted a partial block.");
    }
    catch (ArgumentException)
    {
        if (!data.AsSpan().SequenceEqual(plain))
            throw new InvalidOperationException("Rejected CBC update changed the buffer.");
    }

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

The first update deliberately submits 15 bytes. CBC rejects the input
and leaves the buffer and IV intact. If a read gives you 21 bytes,
process 16 and save five until the next read. A partial ciphertext
block at the end of the record indicates a framing error.

A short IV or partial CBC block raises `ArgumentException`. A missing IV
or exhausted counter raises `InvalidOperationException`. The `using` blocks
dispose of both native key schedules, even on an exception. Your code
owns the original key array. Clear sensitive keys after their last use.

## Check the block operation and the stream position

Run this as a second console program. It uses the ECB, CBC, output
feedback (OFB) and counter (CTR) examples in
[NIST SP 800-38A, Appendix F](https://doi.org/10.6028/NIST.SP.800-38A).

Check one ECB block first to confirm the key and plaintext. Split the
CTR and OFB messages after byte seven. Each mode generates 16 bytes at
a time, so nine bytes remain for the next update. Decrypting the whole
message at once checks that splitting the input preserved the stream
position.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;
using Mode = OpenPhysical.TinyCryptoNet.BlockCipherMode;

byte[] message = Convert.FromHexString(
    "6BC1BEE22E409F96E93D7E117393172A" +
    "AE2D8A571E03AC9C9EB76FAC45AF8E51");
byte[] key128 = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
byte[] key192 = Convert.FromHexString("8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B");
byte[] key256 = Convert.FromHexString(
    "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4");
byte[] iv = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
byte[] counter = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");

void Check(Mode mode, byte[] key, byte[] initial, int split, string expected)
{
    int length = initial.Length == 0 ? 16 : message.Length;
    byte[] data = message.AsSpan(0, length).ToArray();
    using (var enc = new Cipher(mode, CipherDirection.Encrypt, key))
    {
        if (initial.Length != 0)
            enc.SetIv(initial);
        if (split > 0)
            enc.Update(data.AsSpan(0, split));
        enc.Update(data.AsSpan(split));
    }
    string result = Convert.ToHexString(data);
    if (result != expected)
        throw new InvalidOperationException($"{mode} ciphertext mismatch.");
    using (var dec = new Cipher(mode, CipherDirection.Decrypt, key))
    {
        if (initial.Length != 0)
            dec.SetIv(initial);
        dec.Update(data);
    }
    if (!data.AsSpan().SequenceEqual(message.AsSpan(0, length)))
        throw new InvalidOperationException($"{mode} decryption failed.");
    Console.WriteLine($"{mode} {result}");
}

Check(Mode.AesEcb, key128, [], 0, "3AD77BB40D7A3660A89ECAF32466EF97");
Check(Mode.AesCtr, key128, counter, 7,
    "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF");
Check(Mode.AesOfb, key128, iv, 7,
    "3B3FD92EB72DAD20333449F8E83CFB4A7789508D16918F03F53C52DAC54ED825");
Check(Mode.AesDynamicBlock, key192, [], 0, "BD334F1D6E45F25FF712A214571FA5CC");
Check(Mode.AesDynamicCbc, key256, iv, 16,
    "F58C4C04D6E5F1BA779EABFB5F7BFBD69CFC4E967EDB808D679F777BC6702C7D");

using var ctr = new Cipher(Mode.AesCtr, CipherDirection.Encrypt, key128);
byte[] last = new byte[16];
Array.Fill(last, (byte)0xFF);
ctr.SetIv(last);
byte[] buffer = message.AsSpan().ToArray();
bool rejected = false;
try
{
    ctr.Update(buffer);
}
catch (InvalidOperationException)
{
    rejected = true;
}
if (!rejected || !buffer.AsSpan().SequenceEqual(message))
    throw new InvalidOperationException("CTR limit check failed.");
ctr.Update(buffer.AsSpan(0, 16));
```

The two dynamic checks use 24-byte and 32-byte keys. AES still operates on
16-byte blocks. If the first three checks pass and a later constructor
throws `NotSupportedException`, check the dynamic mode and key width in
the native build. A CTR or OFB mismatch starting at byte eight suggests
an extra `SetIv` call or a new cipher instance between updates.

CTR increments the counter as a big-endian integer. Setting all 16 bytes
to `ff` leaves one block available. The last test asks for 32 bytes,
checks that the buffer stayed intact, then uses the remaining 16 bytes.
