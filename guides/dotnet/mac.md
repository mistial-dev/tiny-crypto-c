<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC-SHA-256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/dotnet/aead/).

## Change one bit in the tag

Follow the [.NET setup](/dotnet/examples/), replace `Program.cs` with
the program below, then run `dotnet run`.

The program generates a fresh key for each run.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] tag = new byte[32];
const MacAlgorithm algorithm = MacAlgorithm.HmacSha256;
try
{
    Mac.Compute(algorithm, key, "payload"u8, tag);
    if (!Mac.Verify(algorithm, key, "payload"u8, tag))
        throw new CryptographicException("Authentic message rejected");

    tag[0] ^= 1;
    if (Mac.Verify(algorithm, key, "payload"u8, tag))
        throw new CryptographicException("Changed tag accepted");
    Console.WriteLine("Changed tag rejected");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

Expect `Changed tag rejected`. The first verification checks the tag that the
sender created. The second flips the low bit of its first byte. A receiver
should discard the message when verification fails.

## Decide which bytes to authenticate

Specify the exact encoding of every field. For example, a newline after
`payload` changes the tag. If a receiver must detect replay, include a
sequence number in the authenticated bytes and track the numbers already
accepted. A valid tag alone can travel with a replayed message.

Use the verifier with the tag length required by your protocol. This example
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/dotnet/hash/).
