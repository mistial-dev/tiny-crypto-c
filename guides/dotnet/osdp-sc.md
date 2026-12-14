<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Establish an OSDP Secure Channel in .NET

An `OsdpSecureChannel` owns one side of the exchange. The controller and
peripheral each contribute eight fresh random bytes. Both peers need the
same provisioned 16-byte Secure Channel Base Key.

## Authenticate the devices and exchange frames

This [.NET example](/dotnet/examples/) runs both peers in one process. It
generates an ephemeral test key for the exchange. A deployed reader uses
the key provisioned for that peripheral. Enable AES and
`TINY_CRYPTO_ENABLE_OSDP_SC` in a custom native build.

The controller sends an encrypted three-byte command, then checks the
peripheral's authenticated reply with no data. A second command carries a
damaged tag so the example can check the rejection path.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(16);
byte[] controllerRandom = RandomNumberGenerator.GetBytes(8);
byte[] peripheralRandom = RandomNumberGenerator.GetBytes(8);
byte[] peripheralProof = new byte[16];
byte[] controllerProof = new byte[16];
byte[] initialRmac = new byte[16];
try
{
    using var controller = OsdpSecureChannel.StartController(
        OsdpKeySource.Provisioned, key, controllerRandom);
    using var peripheral = OsdpSecureChannel.StartPeripheral(
        OsdpKeySource.Provisioned, key, controllerRandom, peripheralRandom, peripheralProof);
    controller.VerifyPeripheral(peripheralRandom, peripheralProof, controllerProof);
    peripheral.CompletePeripheral(controllerProof, initialRmac);
    controller.CompleteController(initialRmac);

    ReadOnlySpan<byte> command = [0x53, 1, 0x1D, 0, 9, 2, 0x17, 0x69];
    ReadOnlySpan<byte> reply = [0x53, 0x81, 0x0D, 0, 9, 2, 0x16, 0x40];
    ReadOnlySpan<byte> data = [1, 2, 3];
    byte[] ciphertext = new byte[OsdpSecureChannel.CiphertextSize(data.Length)];
    Span<byte> plaintext = new byte[ciphertext.Length];
    byte[] tag = new byte[4];

    controller.Seal(command, data, ciphertext, tag);
    int count = peripheral.Open(command, ciphertext, tag, plaintext);
    if (!plaintext[..count].SequenceEqual(data))
        throw new CryptographicException("Wrong command data.");

    peripheral.Seal(reply, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag);
    if (controller.Open(reply, ReadOnlySpan<byte>.Empty, tag, Span<byte>.Empty) != 0)
        throw new CryptographicException("Unexpected reply data.");

    ReadOnlySpan<byte> next = [0x53, 1, 0x1D, 0, 10, 2, 0x17, 0x69];
    controller.Seal(next, data, ciphertext, tag);
    tag[0] ^= 1;
    try
    {
        peripheral.Open(next, ciphertext, tag, plaintext);
        throw new CryptographicException("Changed tag accepted.");
    }
    catch (OsdpAuthenticationException)
    {
        Console.WriteLine("Changed tag rejected.");
    }
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

## Encode the authenticated prefix

The first length field, `1D 00`, counts eight prefix bytes, 16 bytes of
padded ciphertext, the four-byte tag and a one-byte link checksum. The
reply omits ciphertext, so its length drops to 13 bytes. The application
computes and checks the link trailer separately.

Use `OsdpSecureChannel.CiphertextSize` before encoding the packet length.
Pass the exact authenticated prefix and a separate four-byte tag to `Seal`
or `Open`. Your transport owns frame sequencing and retransmission.

## Retry and teardown

Keep a copy of the serialized bytes for a transport retry. Calling `Seal`
again advances the message authentication code (MAC) chain. The two peers
would then compute different tags for the same payload.
Process one command and its reply before
starting the next pair.

`OsdpAuthenticationException` signals failed verification. Discard the
session and start a fresh exchange. `OsdpBufferTooSmallException` identifies
a sizing problem and allows retry with more space. Keep a separate
destination at least as long as the ciphertext, then read only the prefix
of plaintext whose length `Open` returns. See [OSDP frame handling](/ffi/#osdp-secure-channel).
