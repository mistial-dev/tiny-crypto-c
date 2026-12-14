<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Establish an OSDP Secure Channel in .NET

An `OsdpSecureChannel` owns one side of the exchange. The controller and
peripheral each contribute eight fresh random bytes. Both peers need the
same provisioned 16-byte Secure Channel Base Key.

## Exercise the handshake locally

This [.NET example](/dotnet/examples/) runs both peers in one process. It
generates an ephemeral test key for the exchange. A deployed reader uses
the key provisioned for that peripheral.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(16);
byte[] controllerRandom = RandomNumberGenerator.GetBytes(8);
byte[] peripheralRandom = RandomNumberGenerator.GetBytes(8);
Span<byte> peripheralProof = stackalloc byte[16];
Span<byte> controllerProof = stackalloc byte[16];
Span<byte> initialRmac = stackalloc byte[16];
try
{
    using var controller = OsdpSecureChannel.StartController(
        OsdpKeySource.Provisioned, key, controllerRandom);
    using var peripheral = OsdpSecureChannel.StartPeripheral(
        OsdpKeySource.Provisioned, key, controllerRandom, peripheralRandom, peripheralProof);
    controller.VerifyPeripheral(peripheralRandom, peripheralProof, controllerProof);
    peripheral.CompletePeripheral(controllerProof, initialRmac);
    controller.CompleteController(initialRmac);
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

## Protect the next frame

Use `OsdpSecureChannel.CiphertextSize` before encoding the packet length.
Pass the exact authenticated prefix and a separate four-byte tag to `Seal`
or `Open`. Your transport owns frame sequencing and retransmission.

`OsdpAuthenticationException` signals failed verification. Discard the
session and start a fresh exchange. `OsdpBufferTooSmallException` identifies
a sizing problem. See [OSDP frame handling](/ffi/#osdp-secure-channel).
