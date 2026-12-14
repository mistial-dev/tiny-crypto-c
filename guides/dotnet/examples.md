<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Build and run Tiny-Crypto examples in .NET

The examples use .NET 8, C# 12 and [OpenPhysical.TinyCryptoNet](/dotnet/).
Create one console project and replace its `Program.cs` with the example you
want to run. Keep the working directory at the repository root so examples
that use test data can find `tests/vectors`.

## Build the native library once

The project reference supplies the C# API. CMake builds the shared library
that implements those calls. These Linux and macOS commands enable the full
set of operations for the examples.
For an application, choose the [operations you use](/configuration/).

```sh
dotnet new console -f net8.0 -o build-net/demo
dotnet add build-net/demo reference bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj
cmake -S . -B build-net/native -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_AES_ENABLE_KW=ON \
  -DTINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled
cmake --build build-net/native --target tiny-crypto-c-ffi
```

## Hash two chunks

Save this as `build-net/demo/Program.cs`. Splitting the input leaves the SHA-256
digest unchanged. The program prints the digest of the three bytes `abc`.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

using var hash = new IncrementalDigest(DigestAlgorithm.Sha256);
hash.AppendData("a"u8);
hash.AppendData("bc"u8);
Span<byte> digest = new byte[hash.HashLengthInBytes];
int written = hash.Finish(digest);
Console.WriteLine(Convert.ToHexString(digest[..written]));
```

## Run the console program

```sh
dotnet build build-net/demo -c Release -o build-net/app
ext=so
if [ "$(uname -s)" = Darwin ]; then ext=dylib; fi
cp -L "build-net/native/libtiny-crypto-c-ffi.$ext" build-net/app/
dotnet build-net/app/demo.dll
```

Expect `BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD`.
If the loader throws `DllNotFoundException`, check the library filename and
process architecture. For `PlatformNotSupportedException`, check the
[ABI and layout](/ffi/#scope) of the native build. A disabled operation
raises `NotSupportedException`.
