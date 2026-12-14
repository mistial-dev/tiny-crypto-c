<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the TWIC Canceled Card List in .NET

Use `TwicCcl.IsFresh` to evaluate trusted timestamps and `TwicCcl.Contains` to
search a complete CSV file. Authenticate the list and its publication metadata
before either operation. Supply the [binary FASC-N](/dotnet/fascn/) from the
credential.

## Test a cancellation

The [console example](/dotnet/examples/) uses a synthetic all-zero lookup key
and a single line ending in LF. The Unix timestamps are in seconds. The
publication floor prevents an older list from replacing a newer one.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

ReadOnlySpan<byte> csv =
    "00000000000000000000000000000000000000000000000000,01Jan2025\n"u8;
byte[] identifier = new byte[Fascn.EncodedSize];
if (!TwicCcl.IsFresh(publishedAt: 1735689600, receivedAt: 1735689610,
                     now: 1735689660, maxAge: 300, minimumPublication: 1735689600))
    throw new InvalidOperationException("List is stale.");
bool cancelled = TwicCcl.Contains(csv, identifier, maxRecords: 1);
if (!cancelled)
    throw new InvalidOperationException("Expected a list match.");
Console.WriteLine("Card cancelled");
```

## Interpret results

Expect `Card cancelled`. Stop on a match. A `false` result from `Contains`
means this list has no entry for the identifier. Continue with the remaining
credential checks only after confirming the list is current.

A truncated line or malformed record raises `ArgumentException`, even after
a matching row. Exceeding `maxRecords` raises `OverflowException`. Neither
error establishes that a credential is clear of cancellation.
