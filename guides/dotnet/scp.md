<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a GlobalPlatform SCP03 session in .NET

Use `Scp03Configuration` for the implementation option and static encryption
and MAC keys provisioned on the card. `BeginHost` verifies the card cryptogram
before returning a session. Complete EXTERNAL AUTHENTICATE before protecting
application commands.

## Run both sides of the exchange

The [console example](/dotnet/examples/) simulates the host and card. It uses
separate random test keys and the eight-byte challenge format. The host
requests command MAC and encryption at security level `0x03`.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] enc = RandomNumberGenerator.GetBytes(16);
byte[] mac = RandomNumberGenerator.GetBytes(16);
byte[] hostChallenge = RandomNumberGenerator.GetBytes(8);
byte[] cardChallenge = RandomNumberGenerator.GetBytes(8);
Span<byte> proof = stackalloc byte[16];
Span<byte> command = stackalloc byte[64];
try
{
    var config = new Scp03Configuration(0x70, enc, mac);
    using var card = Scp03Session.BeginCard(
        config, hostChallenge, cardChallenge, proof, out int length);
    using var host = Scp03Session.BeginHost(
        config, hostChallenge, cardChallenge, proof[..length]);
    int count = host.WriteExternalAuthentication(0x84, 0x03, command);
    card.AcceptExternalAuthentication(new ApduCommandHeader(0x84, 0x82, 0x03, 0),
                                      command[..count]);
    host.FinishExternalAuthentication(0x9000);
}
finally
{
    CryptographicOperations.ZeroMemory(enc);
    CryptographicOperations.ZeroMemory(mac);
}
```

## Connect a real card

The simulated card accepts the command before the host supplies `0x9000`.
With a reader, use the actual status word from the response. Keep the static
key spans stable until session creation returns.

A failed cryptogram check raises `Scp03Exception`. Stop the exchange, dispose
the session and generate a fresh challenge for the next attempt. See the
[SCP03 host API](/ffi/#scp03) for command and response protection.
