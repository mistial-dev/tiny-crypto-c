<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# CRC-32, DESFire CRC-32, CRC_A and CRC_B in .NET

`Crc.Update32(uint, ReadOnlySpan<byte>)` and
`Crc.Update16(ushort, ReadOnlySpan<byte>)` return the raw register after each
chunk. Store that number for the next call. Each message needs its own
register, with no object to allocate or dispose.

## Enable checksums

Use [OpenPhysical.TinyCryptoNet with the full native build](/dotnet/examples/)
or set `-DTINY_CRYPTO_ENABLE_CRC=ON` in a custom FFI build. A disabled
[checksum operation](/ffi/#transmission-checksums) raises
`NotSupportedException`. The CRC module works independently of the ciphers.

## Check all four profiles

Use the following as `Program.cs` in the example project. The two CRC-32
profiles share a register. CRC_A and CRC_B need separate registers from
the first byte because they start with different values.

```csharp
using System;
using System.Buffers.Binary;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> message = "123456789"u8;
ReadOnlySpan<byte> first = message[..4];
ReadOnlySpan<byte> last = message[4..];

uint raw32 = Crc.Update32(uint.MaxValue, first);
ushort rawA = Crc.Update16(0x6363, first);
ushort rawB = Crc.Update16(ushort.MaxValue, first);

uint desfire = Crc.Update32(raw32, last);
uint ieee = ~desfire;
ushort crcA = Crc.Update16(rawA, last);
ushort crcB = (ushort)(Crc.Update16(rawB, last) ^ ushort.MaxValue);

if (ieee != 0xCBF43926u || desfire != 0x340BC6D9u ||
    crcA != 0xBF05 || crcB != 0x906E)
    throw new InvalidOperationException("Checksum mismatch.");

Span<byte> frame = new byte[11];
message.CopyTo(frame);
BinaryPrimitives.WriteUInt16LittleEndian(frame[message.Length..], crcA);
Console.WriteLine(Convert.ToHexString(frame));

ushort received = BinaryPrimitives.ReadUInt16LittleEndian(frame[^2..]);
if (received != Crc.Update16(0x6363, frame[..^2]))
    throw new InvalidOperationException("Frame checksum mismatch.");
```

The program prints `31323334353637383905BF`. The final two bytes are
`05 BF`, the little-endian encoding of `0xBF05`. CRC_B also travels
least significant byte first. Use `WriteUInt32LittleEndian` and four
bytes of room for DESFire CRC-32.

## Check a received frame

Check the frame length before slicing off the checksum. Feed only the
bytes the protocol covers into the update calls. An empty chunk leaves
the register unchanged. For IEEE CRC-32 and CRC_B, apply the final
complement once after the last chunk. DESFire CRC-32 and CRC_A use the
raw register. The XOR with `ushort.MaxValue` flips exactly 16 bits even in a
checked C# build.

A failed comparison is a frame error. The update methods return a number
for any byte sequence, including damaged input. Use a MAC or signature
when the receiver needs to authenticate the sender.

Run the example to check the managed calls and wire order. Run
`ctest --test-dir build -R '^test_crc$'` in a native test build for the
polynomial and streaming tests.
