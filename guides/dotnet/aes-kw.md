<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in .NET

Use `KeyWrap` to store key material under a separate key-encryption key
(KEK). `Wrap` accepts the KEK and key data as `ReadOnlySpan<byte>` and
writes the protected bytes into your `Span<byte>`. `TryUnwrap` verifies
the result before you use the recovered key.

## Choose the format

Follow the format specified by the protocol. KW (RFC 3394) and KWP
(RFC 5649) use distinct integrity values even for the same aligned input.

| Mode              | Key data                         | Wrapped bytes                   | Recovery buffer                     |
| ----------------- | -------------------------------- | ------------------------------- | ----------------------------------- |
| `KeyWrapMode.Kw`  | At least 16 bytes, multiple of 8 | Input plus 8                    | Exactly the original size or larger |
| `KeyWrapMode.Kwp` | At least 1 byte                  | Round input up to 8, then add 8 | At least wrapped size minus 8       |

For example, wrapping 13 bytes with KWP takes 24 bytes. Recovery needs
16 bytes of scratch space. On success, `written` is 13 and the remaining
three bytes hold verified zero padding. Only `output[..written]` is key
material. Bytes beyond the working area stay untouched.

## Build the example

Create a .NET 8 console project from the repository root. The project uses
[OpenPhysical.TinyCryptoNet](/dotnet/) and a native build with key wrap enabled.

```sh
dotnet new console -f net8.0 -o build-kw/demo
dotnet add build-kw/demo reference bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj
cmake -S . -B build-kw/native -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_AES=ON -DTINY_CRYPTO_AES_ENABLE_KW=ON
cmake --build build-kw/native --target tiny-crypto-c-ffi
```

The configured KEK widths can differ between modes and directions. Use
`CanWrap` and `CanUnwrap` to check the operation you need. Pass a KEK length
in bytes (16, 24 or 32). In this example, pass 16 to both checks. The 32-byte
content key determines the record length, while the 16-byte KEK selects
AES-128. See [AES configuration](/configuration/) for build options.

## Store and recover a 32-byte key

Replace `build-kw/demo/Program.cs` with this program. It generates temporary
keys and keeps the 40-byte storage record in memory. For persistent storage,
save the wrapped bytes, format and KEK identifier. Retrieve the KEK from a
separate protected store when reading the record.

The two `Check` calls use public test inputs. The first checks RFC 3394
section 4.1. The second wraps the first 13 bytes with KWP. Both verify the
expected encoding, round trip and rejection of a one-bit change.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] storageKey = new byte[16];
byte[] content = new byte[32];
Span<byte> recoveredKey = new byte[32];
try
{
    RandomNumberGenerator.Fill(storageKey);
    RandomNumberGenerator.Fill(content);
    const KeyWrapMode mode = KeyWrapMode.Kw;
    if (!KeyWrap.CanWrap(mode, storageKey.Length) ||
        !KeyWrap.CanUnwrap(mode, storageKey.Length))
        throw new NotSupportedException("Enable AES-128 KW in both directions.");

    byte[] record = new byte[KeyWrap.GetWrappedSize(mode, content.Length)];
    int stored = KeyWrap.Wrap(mode, storageKey, content, record);
    if (stored != 40 ||
        !KeyWrap.TryUnwrap(mode, storageKey, record.AsSpan(0, stored),
                           recoveredKey, out int count) ||
        !CryptographicOperations.FixedTimeEquals(recoveredKey[..count], content))
        throw new CryptographicException("Stored key failed verification.");
}
finally
{
    CryptographicOperations.ZeroMemory(recoveredKey);
    CryptographicOperations.ZeroMemory(content);
    CryptographicOperations.ZeroMemory(storageKey);
}

byte[] kek = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
Check(KeyWrapMode.Kw, kek, key, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
Check(KeyWrapMode.Kwp, kek, key.AsSpan(0, 13), "4D599CBE3ABE0C9F59B94077C77D3D8B0C862BE0F7EB093A");

static void Check(KeyWrapMode mode, ReadOnlySpan<byte> kek, ReadOnlySpan<byte> key,
                  string expected)
{
    if (!KeyWrap.CanWrap(mode, kek.Length) || !KeyWrap.CanUnwrap(mode, kek.Length))
        throw new NotSupportedException($"Enable {mode} for AES-128.");

    Span<byte> wrapped = new byte[KeyWrap.GetWrappedSize(mode, key.Length)];
    int size = KeyWrap.Wrap(mode, kek, key, wrapped);
    if (!wrapped[..size].SequenceEqual(Convert.FromHexString(expected)))
        throw new CryptographicException("Unexpected wrapped key.");

    Span<byte> recovered = new byte[KeyWrap.GetUnwrappedCapacity(mode, size)];
    try
    {
        if (!KeyWrap.TryUnwrap(mode, kek, wrapped, recovered, out int written) ||
            !CryptographicOperations.FixedTimeEquals(recovered[..written], key))
            throw new CryptographicException("Key recovery failed.");

        key.CopyTo(wrapped[8..]);
        KeyWrap.Wrap(mode, kek, wrapped.Slice(8, key.Length), wrapped);
        if (!KeyWrap.TryUnwrap(mode, kek, wrapped, wrapped, out written) ||
            !CryptographicOperations.FixedTimeEquals(wrapped[..written], key))
            throw new CryptographicException("In-place recovery failed.");

        KeyWrap.Wrap(mode, kek, wrapped[..written], wrapped);
        wrapped[0] ^= 1;
        if (KeyWrap.TryUnwrap(mode, kek, wrapped, recovered, out written) || written != 0)
            throw new CryptographicException("Modified wrap passed verification.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(recovered);
        CryptographicOperations.ZeroMemory(wrapped);
    }
}
```

## Run on Linux or macOS

```sh
dotnet build build-kw/demo -c Release -o build-kw/app
ext=so
if [ "$(uname -s)" = Darwin ]; then ext=dylib; fi
cp -L "build-kw/native/libtiny-crypto-c-ffi.$ext" build-kw/app/
dotnet build-kw/app/demo.dll
```

Expect exit status zero. The checks throw on a wrong size, unexpected
encoding, failed recovery or accepted modification.

## Size buffers and reuse storage

`GetWrappedSize` and `GetUnwrappedCapacity` return zero for an invalid size,
unknown mode or disabled module. Check the expected record size before
allocating from input. C# spans use `int` lengths. A wrapped size beyond
`int.MaxValue` raises `OverflowException`. Use a span over the array when
slicing key material. A range on a byte array makes a separate copy,
which would survive clearing the original array.

The in-place check starts with key data eight bytes into the destination.
It unwraps over the same span and wraps again from offset zero. Arbitrary
overlap is supported, including overlap with a KEK. Keep the KEK separate
if you need it again. During recovery, the destination briefly holds
unverified data. Keep it private until the call succeeds and erase the
whole working buffer after use.

## Handle rejection and errors

- `TryUnwrap` returns `false` for an integrity, length-indicator or padding
  mismatch. It sets `written` to zero and clears the working area.
- An invalid data length or short destination raises `ArgumentException`
  before the call changes the destination. Discard any previous contents.
- An unavailable operation or unsupported KEK width raises
  `NotSupportedException`. An unexpected native failure raises
  `InvalidOperationException`.

Reject malformed and unauthenticated records alike. Keep a count of failed
attempts per KEK and apply the limit appropriate to the application.
