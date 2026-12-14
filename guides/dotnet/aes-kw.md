<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in .NET

## Build the example

Create a .NET 8 console project from the repository root. The project uses
[OpenPhysical.TinyCryptoNet](/dotnet/) and a native build with key wrap enabled.

```sh
dotnet new console -f net8.0 -o build-kw/demo
dotnet add build-kw/demo reference bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj
cmake -S . -B build-kw/native -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_AES_ENABLE_KW=ON
cmake --build build-kw/native --target tiny-crypto-c-ffi
```

## Wrap and verify

Replace `build-kw/demo/Program.cs` with this code. The second call uses KWP
for the first 13 bytes of the public test key. Both calls check the wrapped
bytes, recover the key and reject a one-bit change.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] kek = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
Check(KeyWrapMode.Kw, kek, key, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
Check(KeyWrapMode.Kwp, kek, key.AsSpan(0, 13), "4D599CBE3ABE0C9F59B94077C77D3D8B0C862BE0F7EB093A");

static void Check(KeyWrapMode mode, ReadOnlySpan<byte> kek, ReadOnlySpan<byte> key,
                  string expected)
{
    if (!KeyWrap.CanWrap(mode, kek.Length) || !KeyWrap.CanUnwrap(mode, kek.Length))
        throw new NotSupportedException($"Enable {mode} for AES-128.");

    Span<byte> wrapped = stackalloc byte[KeyWrap.GetWrappedSize(mode, key.Length)];
    int size = KeyWrap.Wrap(mode, kek, key, wrapped);
    if (!wrapped[..size].SequenceEqual(Convert.FromHexString(expected)))
        throw new CryptographicException("Unexpected wrapped key.");

    Span<byte> recovered = stackalloc byte[KeyWrap.GetUnwrappedCapacity(mode, size)];
    try
    {
        if (!KeyWrap.TryUnwrap(mode, kek, wrapped, recovered, out int written) ||
            !CryptographicOperations.FixedTimeEquals(recovered[..written], key))
            throw new CryptographicException("Key recovery failed.");

        wrapped[0] ^= 1;
        if (KeyWrap.TryUnwrap(mode, kek, wrapped, recovered, out written) || written != 0)
            throw new CryptographicException("Modified wrap passed verification.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(recovered);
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

The program exits with status zero on success. `TryUnwrap` returns `false`
on an integrity failure. A short buffer raises `ArgumentException`.
For KWP, use only `recovered[..written]` after a successful call.
