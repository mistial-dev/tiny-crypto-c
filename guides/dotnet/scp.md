<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate and exchange GlobalPlatform SCP03 commands in .NET

`Scp03Session` holds one side of a secure channel. The host verifies the
card cryptogram, sends EXTERNAL AUTHENTICATE and checks the returned
status word. Once both sides agree on the security level, they can protect
commands and responses.

## Configure both roles

Use the [.NET example project](/dotnet/examples/) with the full native
build. A custom build needs `TINY_CRYPTO_ENABLE_SCP` and
`TINY_CRYPTO_SCP_ENABLE_03` with both roles, S8 and AES-128 enabled.
`SupportsKeyLength` takes a byte count. The implementation option comes
from the card's Security Domain. This example uses option `0x60`, eight-byte
challenges and security level `0x33` for encryption and MACs in both directions.

## Verify the handshake, command and response

Save this program as `Program.cs`. Both endpoints run locally with fixed
test inputs. A separate host first checks a damaged cryptogram. The
successful exchange sends the five bytes of `query` and returns `01 02`.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] enc = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
byte[] mac = Convert.FromHexString("101112131415161718191A1B1C1D1E1F");
byte[] hostChallenge = Convert.FromHexString("0001020304050607");
byte[] cardChallenge = Convert.FromHexString("08090A0B0C0D0E0F");
Span<byte> proof = new byte[8];
Span<byte> wire = new byte[64];
Span<byte> clear = new byte[64];
try
{
    if (!Scp03Session.SupportsKeyLength(enc.Length))
        throw new NotSupportedException("Enable SCP03 with AES-128.");
    var config = new Scp03Configuration(0x60, enc, mac);
    using var card = Scp03Session.BeginCard(
        config, hostChallenge, cardChallenge, proof, out int size);

    byte[] damaged = proof[..size].ToArray();
    damaged[0] ^= 1;
    try
    {
        using var rejected = Scp03Session.BeginHost(
            config, hostChallenge, cardChallenge, damaged);
        throw new CryptographicException("Damaged cryptogram accepted.");
    }
    catch (Scp03Exception error) when (error.Status == NativeStatus.Invalid)
    {
        Console.WriteLine($"Rejected cryptogram with status {error.Status}.");
    }

    using var host = Scp03Session.BeginHost(
        config, hostChallenge, cardChallenge, proof[..size]);
    const ScpSecurityLevel level = ScpSecurityLevel.CommandMac |
        ScpSecurityLevel.CommandEncryption | ScpSecurityLevel.ResponseMac |
        ScpSecurityLevel.ResponseEncryption;
    int count = host.WriteExternalAuthentication(0x84, level, wire);
    card.AcceptExternalAuthentication(new(0x84, 0x82, (byte)level, 0), wire[..count]);
    host.FinishExternalAuthentication(0x9000);

    var original = new ApduCommandHeader(0xC7, 0xCA, 0, 0);
    var header = original;
    count = host.ProtectCommand(ref header, "query"u8, wire);
    int length = card.UnprotectCommand(ref header, wire[..count], clear);
    if (header != original || !clear[..length].SequenceEqual("query"u8))
        throw new CryptographicException("Command mismatch.");

    ReadOnlySpan<byte> response = [0x01, 0x02];
    count = card.ProtectResponse(0x9000, response, wire);
    length = host.UnprotectResponse(0x9000, wire[..count], clear);
    if (!clear[..length].SequenceEqual(response))
        throw new CryptographicException("Response mismatch.");
}
finally
{
    CryptographicOperations.ZeroMemory(enc);
    CryptographicOperations.ZeroMemory(mac);
    CryptographicOperations.ZeroMemory(clear);
}
```

Expect one rejection message from the deliberately damaged proof. The
second handshake uses the original proof. The final two comparisons check
that both peers recovered the expected bytes in each direction.

## Connect a reader

Generate a fresh host challenge for INITIALIZE UPDATE. Use the card challenge
and cryptogram from its response. `Scp03Configuration` borrows both key spans
until session creation returns. Keep their contents stable throughout that call.

`WriteExternalAuthentication` writes the data field. Send those bytes with
the header `84 82 33 00` and the encoded length. Pass the actual status word
to `FinishExternalAuthentication`. The local example supplies `0x9000` after
the simulated card accepts the command.

`ProtectCommand` changes the header by reference. Send the updated header
and exactly `wire[..count]`. On the return path, supply the response status
word separately to `UnprotectResponse`. Consume only the returned plaintext
slice and finish the response before protecting the next command.

## Handle interrupted exchanges

`Scp03Exception.Status` is a `NativeStatus` value that names the
[native result code](/ffi/#scp03). A failed
card proof stops session creation. If a transport failure leaves delivery
uncertain, abort and dispose the session and start a new handshake.
The `using` declarations dispose both endpoints even if a check throws.
