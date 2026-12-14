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
