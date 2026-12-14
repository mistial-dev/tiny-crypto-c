<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read TWIC barcode fields in .NET

Pass the decoded ANSI AAMVA bytes to `Aamva.TryFindSubfile`. The directory
stores offsets in bytes. Preserve the separators and line endings from the
decoder so those offsets still identify the correct fields.

## Distinguish an empty field from a missing one

This [console example](/dotnet/examples/) uses a synthetic record with an
`ID` subfile. `DAA` is present with an empty value, `DAB` contains `VALUE`,
and `DAC` is absent.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> payload = "@\n\u001e\rANSI 999999100001ID00310015IDDAA\nDABVALUE\r"u8;
if (!Aamva.TryFindSubfile(payload, "ID"u8, out var id))
    throw new InvalidOperationException("Missing ID subfile.");
if (!Aamva.TryFindField(id, "DAA"u8, out var empty) || !empty.IsEmpty ||
    !Aamva.TryFindField(id, "DAB"u8, out var field) || !field.SequenceEqual("VALUE"u8) ||
    Aamva.TryFindField(id, "DAC"u8, out _))
    throw new InvalidOperationException("Unexpected field layout.");
if (Aamva.TryFindSubfile(payload, "DL"u8, out _))
    throw new InvalidOperationException("Unexpected DL subfile.");
try
{
    Aamva.TryFindSubfile(payload[..^1], "ID"u8, out _);
    throw new InvalidOperationException("Accepted a truncated barcode.");
}
catch (ArgumentException)
{
    // The directory still declares 15 bytes, but only 14 remain.
}
Console.WriteLine(System.Text.Encoding.ASCII.GetString(field));
```

The program prints `VALUE`.

## Keep borrowed spans valid

In `ID00310015`, the directory points to a 15-byte subfile at byte offset
31. The subfile includes the two bytes `ID` and the final carriage return. The field value
borrows the same buffer. Finish reading before returning the buffer to a pool.

A missing field returns `false`. A malformed record or duplicate identifier
raises `ArgumentException`. The [barcode reader](/ffi/#aamva-barcode-fields)
extracts data. Verify the credential independently before using it for access.
