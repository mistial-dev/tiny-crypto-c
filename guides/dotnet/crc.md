<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Incremental CRC-32 in .NET

`Crc.Update32` returns the raw register. Supply the initial value once, then
pass each result to the next call. The initial value, final complement and
wire byte order all come from the protocol.

## Verify a split message

Run this in the [.NET example project](/dotnet/examples/). For CRC-32/ISO-HDLC,
start with all bits set and invert the register once after the last chunk.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

uint register = Crc.Update32(uint.MaxValue, "1234"u8);
register = Crc.Update32(register, "56789"u8);
uint checksum = ~register;
if (checksum != 0xCBF43926u)
    throw new InvalidOperationException("CRC-32 check failed.");
Console.WriteLine(checksum.ToString("X8"));
```

## Compare the right value

Before inversion, the register is `340BC6D9`. Inverting between chunks changes
the second call's starting state. To diagnose a mismatch, compare the raw
registers at the same packet boundary before looking at serialized bytes.

`Crc.Update16` uses a `ushort` register. Select the matching
[checksum operation](/ffi/#transmission-checksums) in the native build.
A disabled operation raises `NotSupportedException`. Use a MAC or signature
when the receiver needs to authenticate a message.
