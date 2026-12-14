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
on both calls. The two bytes `v1` stand in for a header in this test.

Run this as a separate console program. Each mode uses a different public
test key. Allocate a ciphertext buffer the same length as the plaintext
and keep the tag separate.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

var cases = new[] { (AeadMode.Ccm, 0x42), (AeadMode.Eax, 0x43), (AeadMode.EaxPrime, 0x44) };
foreach (var (mode, firstByte) in cases)
{
    byte[] key = new byte[16];
    key[0] = (byte)firstByte;
    if (!Aead.CanSeal(mode, key.Length) || !Aead.CanOpen(mode, key.Length))
        throw new NotSupportedException($"Build lacks {mode} with a 16-byte key.");
    bool prime = mode == AeadMode.EaxPrime;
    byte[] nonce = prime ? "v1"u8.ToArray() : new byte[12];
    if (!prime)
        nonce[0] = 0x22;
    ReadOnlySpan<byte> header = prime ? default : "v1"u8;
    byte[] packet = new byte["payload"u8.Length];
    byte[] clear = new byte[packet.Length];
    byte[] tag = new byte[prime ? 4 : 16];
    Aead.Seal(mode, key, nonce, header, "payload"u8, packet, tag, shortTag: prime);
    if (!Aead.TryOpen(mode, key, nonce, header, packet, tag, clear, shortTag: prime) ||
        !clear.AsSpan().SequenceEqual("payload"u8))
        throw new CryptographicException("Authentic packet rejected.");

    tag[0] ^= 1;
    if (Aead.TryOpen(mode, key, nonce, header, packet, tag, clear, shortTag: prime))
        throw new CryptographicException("Changed tag accepted.");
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
