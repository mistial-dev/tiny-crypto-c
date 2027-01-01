<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt a packet and check its header

Suppose a receiver reads a version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
AES-GCM can authenticate that header along with the encrypted payload.
The header is called associated data.

Here the sender encrypts the seven bytes of `payload` and authenticates the
two bytes of `v1`. Keep the 12-byte nonce and 16-byte tag with the seven
ciphertext bytes. Both parties already have the same secret key.

## Open the same packet with two headers

Follow the [.NET setup](/dotnet/examples/), replace `Program.cs` with
the program below, then run `dotnet run`.

The program generates a fresh key for each run.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(16);
byte[] nonce = RandomNumberGenerator.GetBytes(12);
byte[] packet = new byte[7];
byte[] clear = new byte[packet.Length];
byte[] tag = new byte[16];
try
{
    Aead.Seal(AeadMode.Gcm, key, nonce, "v1"u8, "payload"u8, packet, tag);
    if (!Aead.TryOpen(AeadMode.Gcm, key, nonce, "v1"u8, packet, tag, clear) ||
        !clear.AsSpan().SequenceEqual("payload"u8))
        throw new CryptographicException("Authentic packet rejected");

    if (Aead.TryOpen(AeadMode.Gcm, key, nonce, "v2"u8, packet, tag, clear))
        throw new CryptographicException("Changed header accepted");
    Console.WriteLine("Changed header rejected");
}
finally
{
    CryptographicOperations.ZeroMemory(clear);
    CryptographicOperations.ZeroMemory(key);
}
```

Expect `Changed header rejected`. The first open recovers `payload`.
The second changes only the version to `v2`. The tag still covers `v1`,
so the receiver must discard the packet.

## Put the packet on the wire

Choose a nonce allocation scheme that keeps each nonce unique under its key,
including across restarts. Send the original header bytes with the packet.
Even an extra space changes the associated data. Check the agreed tag length
before opening the packet and use the output only after a successful check.

If your format requires CBC or CTR, see [AES block modes](/dotnet/aes/).
Those modes need a separate authentication step specified by the protocol.

## Map the packet fields to CCM, EAX and EAX-prime

CCM and EAX take the nonce and the cleartext header separately. For
ANSI C12.22 EAX-prime, pass the entire header as the nonce, leave the
associated data empty and select a four-byte tag with `shortTag: true`
on both calls. The header must be longer than 16 bytes, and a shorter one
throws `ArgumentException`. The 23-byte header in this test is made-up
data.

Tiny-Crypto 5.0 computes EAX-prime with the C12.22 counter and tag
rules, and records sealed by 4.0 fail to verify. Upgrade both ends
together.

Run this as a separate console program. Each mode uses a different public
test key. Allocate a ciphertext buffer the same length as the plaintext
and keep the tag separate.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

static (byte[] Packet, byte[] Tag) CheckPacket(AeadMode mode, byte[] key, byte[] nonce,
    ReadOnlySpan<byte> header, int tagSize, bool shortTag)
{
    byte[] packet = new byte["payload"u8.Length];
    byte[] clear = new byte[packet.Length];
    byte[] tag = new byte[tagSize];
    Aead.Seal(mode, key, nonce, header, "payload"u8, packet, tag, shortTag);
    if (!Aead.TryOpen(mode, key, nonce, header, packet, tag, clear, shortTag) ||
        !clear.AsSpan().SequenceEqual("payload"u8))
        throw new CryptographicException("Authentic packet rejected.");

    byte[] changed = (byte[])tag.Clone();
    changed[0] ^= 1;
    if (Aead.TryOpen(mode, key, nonce, header, packet, changed, clear, shortTag))
        throw new CryptographicException("Changed tag accepted.");
    return (packet, tag);
}

var cases = new[] { (AeadMode.Ccm, 0x42), (AeadMode.Eax, 0x43), (AeadMode.EaxPrime, 0x44) };
foreach (var (mode, firstByte) in cases)
{
    byte[] key = new byte[16];
    key[0] = (byte)firstByte;
    if (!Aead.CanSeal(mode, key.Length) || !Aead.CanOpen(mode, key.Length))
        throw new NotSupportedException($"Build lacks {mode} with a 16-byte key.");
    if (mode == AeadMode.EaxPrime)
    {
        byte[] header = "meter=0001 message=0042"u8.ToArray();
        CheckPacket(mode, key, header, default, 4, shortTag: true);
        try
        {
            CheckPacket(mode, key, header[..16], default, 4, shortTag: true);
            throw new CryptographicException("16-byte header accepted.");
        }
        catch (ArgumentException)
        {
        }
    }
    else
    {
        byte[] nonce = new byte[12];
        nonce[0] = 0x22;
        CheckPacket(mode, key, nonce, "v1"u8, 16, shortTag: false);
        nonce[0] = 0x23;
        int size = mode == AeadMode.Ccm ? 6 : 4;
        var (packet, tag) = CheckPacket(mode, key, nonce, "v1"u8, size, shortTag: true);
        string label = mode == AeadMode.Ccm ? "ccm-short" : "eax-short";
        Console.WriteLine($"{label} {Convert.ToHexString(packet)} {Convert.ToHexString(tag)}");
    }
    Console.WriteLine($"{mode} rejected the changed tag.");
}
```

Each mode should reject the changed tag. `TryOpen` returns `false` on an
authentication mismatch and clears the affected plaintext bytes. Check
field lengths first. A malformed packet can raise an exception before
the tag check.

- CCM takes a 7 to 13-byte nonce. A 13-byte nonce leaves two bytes for
  the payload length, so it limits the plaintext to 65,535 bytes.
  The default build accepts even tag lengths from 8 to 16 bytes.
- EAX accepts variable-length nonces and normally takes 8 to 16 tag
  bytes. Truncating an EAX tag to four bytes gives a different result
  from using the EAX-prime packet layout.
- GCM normally takes 12 to 16 tag bytes. Use `shortTag: true` only for a
  supported short length required by the protocol, with limits on
  attempts per key. Probe both directions in your installed build.

### Select the tag length before encryption

The second CCM and EAX packets use a fresh test nonce beginning with
`23` in hex. CCM includes the requested length in its authentication
calculation. Ask for six bytes when sealing. Cutting a 16-byte CCM tag
to six bytes gives the wrong value. EAX uses the leading bytes of its
full tag and accepts 4 bytes or more. Here the sender requests four bytes.

Use short tags only for existing formats that require them. Set a fixed
length for each format, check it before opening the packet and limit
failed attempts per key. Discard a packet that fails authentication.
Never retry it with a shorter tag.

## Keep two header fields separate with AES-SIV

The version `v1` and record number `42` join to form `v142`.
The version `v14` and record number `2` would give the same bytes.
[AES-SIV](https://www.rfc-editor.org/rfc/rfc5297.html#section-3)
authenticates the boundaries between fields. Supply up to 126 ordered
components. Empty components count.

The 32-byte test key contains two halves. The first authenticates the
inputs and the second encrypts the payload. Keep the 16-byte synthetic
IV as the tag alongside the ciphertext.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = new byte[32];
for (int i = 0; i < key.Length; ++i)
    key[i] = (byte)i;
if (!AesSiv.CanSeal(key.Length) || !AesSiv.CanOpen(key.Length))
    throw new NotSupportedException("Build lacks AES-SIV with a 32-byte key.");

ReadOnlyMemory<byte>[] fields = ["v1"u8.ToArray(), "42"u8.ToArray()];
byte[] packet = new byte["payload"u8.Length];
byte[] clear = new byte[packet.Length];
byte[] tag = new byte[AesSiv.TagSize];
AesSiv.Seal(key, fields, "payload"u8, packet, tag);
if (!AesSiv.TryOpen(key, fields, packet, tag, clear) ||
    !clear.AsSpan().SequenceEqual("payload"u8))
    throw new CryptographicException("Authentic SIV packet rejected.");

byte[] changed = tag.AsSpan().ToArray();
changed[0] ^= 1;
if (AesSiv.TryOpen(key, fields, packet, changed, clear))
    throw new CryptographicException("Changed SIV tag accepted.");
ReadOnlyMemory<byte>[] regrouped = ["v14"u8.ToArray(), "2"u8.ToArray()];
if (AesSiv.TryOpen(key, regrouped, packet, tag, clear))
    throw new CryptographicException("Changed field boundaries accepted.");
Console.WriteLine("Rejected both altered SIV packets.");
```

The second rejection shows why the receiver needs the original field
boundaries. Repeating the same key, fields and plaintext produces the
same packet, revealing repetitions. When the format uses a nonce, pass
it as the last component on both calls. Builds can enable 32, 48 and
64-byte combined keys separately.

## Encrypt an AES-GCM packet in chunks

Suppose the first read delivers seven bytes of a 64-byte header.
Pass those bytes to `AppendAssociatedData`, then supply the remaining
57. Once the header is complete, `Update` encrypts each payload chunk
in place. This program gives it 13 bytes and then 51. The result must
match encryption in one call.

Run this separate [console program](/dotnet/examples/) with the full
native build. It replays
[NIST AES-128-GCM example 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
to check the default 16-byte tag and an explicit 8-byte tag. Repeating
the key and nonce here is strictly for the public test vector. For real
packets, choose a fresh nonce for every encryption under a key.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = Convert.FromHexString("FEFFE9928665731C6D6A8F9467308308");
byte[] nonce = Convert.FromHexString("CAFEBABEFACEDBADDECAF888");
byte[] aad = Convert.FromHexString(
    "3AD77BB40D7A3660A89ECAF32466EF97F5D3D58503B9699DE785895A96FDBAAF" +
    "43B1CD7F598ECE23881B00E3ED0306887B0C785E27E8AD3F8223207104725DD4");
byte[] plain = Convert.FromHexString(
    "D9313225F88406E5A55909C5AFF5269A86A7A9531534F7DA2E4C303D8A318A72" +
    "1C3C0C95956809532FCF0E2449A6B525B16AEDF5AA0DE657BA637B391AAFD255");
byte[] expected = Convert.FromHexString("64C0232904AF398A5B67C10B53A5024D");
byte[] clear = new byte[plain.Length];
try
{
    if (!GcmSealer.IsAvailable(key.Length) || !Aead.CanSeal(AeadMode.Gcm, key.Length) ||
        !Aead.CanOpen(AeadMode.Gcm, key.Length))
        throw new NotSupportedException("Enable AES-128-GCM streaming seal and one-shot seal and open.");

    var full = Replay(false);
    var reduced = Replay(true);
    if (!full.Packet.AsSpan().SequenceEqual(reduced.Packet))
        throw new CryptographicException("Changing tag length changed ciphertext.");
    Console.WriteLine($"ciphertext {Convert.ToHexString(full.Packet)}");
    Console.WriteLine($"tag {Convert.ToHexString(full.Tag)}");
    Console.WriteLine($"short {Convert.ToHexString(reduced.Tag)}");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
    CryptographicOperations.ZeroMemory(plain);
    CryptographicOperations.ZeroMemory(clear);
}

(byte[] Packet, byte[] Tag) Replay(bool shortTag)
{
    byte[] packet = (byte[])plain.Clone();
    byte[] tag = new byte[shortTag ? 8 : 16];
    using (var stream = shortTag ? new GcmSealer(key, nonce, 8, shortTag: true)
                                 : new GcmSealer(key, nonce))
    {
        stream.AppendAssociatedData(aad.AsSpan(0, 7));
        stream.AppendAssociatedData(aad.AsSpan(7));
        stream.Update(packet.AsSpan(0, 13));
        stream.Update(packet.AsSpan(13));
        if (stream.Finish(tag) != tag.Length || !tag.AsSpan().SequenceEqual(expected.AsSpan(0, tag.Length)))
            throw new CryptographicException("Unexpected GCM tag.");
    }

    byte[] reference = new byte[plain.Length];
    byte[] otherTag = new byte[tag.Length];
    Aead.Seal(AeadMode.Gcm, key, nonce, aad, plain, reference, otherTag, shortTag);
    if (!packet.AsSpan().SequenceEqual(reference) || !tag.AsSpan().SequenceEqual(otherTag))
        throw new CryptographicException("Streaming and one-shot results differ.");
    if (!Aead.TryOpen(AeadMode.Gcm, key, nonce, aad, packet, tag, clear, shortTag) ||
        !plain.AsSpan().SequenceEqual(clear))
        throw new CryptographicException("Authentic packet failed.");

    otherTag[0] ^= 1;
    if (Aead.TryOpen(AeadMode.Gcm, key, nonce, aad, packet, otherTag, clear, shortTag))
        throw new CryptographicException("Accepted a modified tag.");
    return (packet, tag);
}
```

The first `Update`, even with an empty span, ends the associated data
phase. `Finish` writes the tag and consumes the stream. If the destination
might be too small, `TryFinish` returns `false` and allows a retry with
a larger buffer. The `using` block clears native state on early exit.
Pass the complete packet to `TryOpen`. Use the plaintext only on success.
A tag mismatch returns `false` and clears the affected plaintext bytes.

Fix the tag length in the protocol and check it before opening a packet.
Use the 16-byte default unless the protocol specifies another length.
The ordinary range is 12 to 16 bytes. Four- and eight-byte tags require
`shortTag: true` on both sides and the packet and key-use limits in
[NIST SP 800-38D Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).
