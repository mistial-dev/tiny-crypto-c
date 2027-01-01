<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# OpenPhysical.TinyCryptoNet · Cryptography and smart card protocols for .NET

OpenPhysical.TinyCryptoNet is the .NET library in the Tiny-Crypto family.
Hash a message directly from a `ReadOnlySpan<byte>` into a buffer you own,
validate a certificate or open a secure channel to a card. The managed assembly
has no third-party dependencies. To limit deployment size, build the native
library with only the operations and key sizes your application uses.

[Quick Start](#quick-start) · [API Reference](#api-reference)

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) ·
[Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) ·
[Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)

## Features

- Pass input and output as spans. Hash a message in one call or in chunks.
- Parse PIV and TWIC objects. Validate certificates and CMS signatures with
  explicit trust anchors and work limits. Then
  [check the peer's identity](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/x509-path.md#after-path-validation).
- Read a [TWIC Privacy Key](https://tiny-crypto.mistial.dev/dotnet/twic/)
  from a card or barcode and encrypt or decrypt private objects in place.
- Manage GlobalPlatform SCP01, SCP02, SCP03, SCP11 and OSDP Secure Channel
  sessions while your application handles transport.

The NuGet package supplies `OpenPhysical.TinyCryptoNet.dll` and XML API
documentation for .NET 8, 9, 10 and 11. Microsoft ended support for .NET 8 and
.NET 9 on [November 10, 2026](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core),
so prefer .NET 10 or 11 for new applications. Build the native `tiny-crypto-c-ffi` library
from the same revision for the application's OS and process architecture.
The separate full-profile CI artifact bundles both libraries.

## Supported Algorithms

The native build selects which operations and key sizes are available.

- **Hashes and MACs** include SHA-2, BLAKE2b, BLAKE2s, HMAC, CMAC and KMAC256.
- **Encryption** includes AES-GCM, CCM, EAX, EAX-prime, SIV, ChaCha20 and
  Salsa20. The stream ciphers require separate authentication.
- **Key handling** includes HKDF, PBKDF2, KBKDF, SSKDF, AN10922 and AES
  key wrap with or without padding.
- **Legacy protocols** use `BlockCipherMode.BlowfishEcb` and `BlockCipherMode.BlowfishCbc`
  (decryption) through `Cipher`, and the NXP AN12304 operations through `Lrp`.
- **Signature verification** covers ECDSA and RSA PKCS #1 v1.5 and PSS. A native library built
  with `TINY_CRYPTO_ENABLE_ED25519` or `TINY_CRYPTO_ENABLE_ED448` also verifies Ed25519 and Ed448
  through `X509.VerifyMessage`, `X509.VerifySignature`, certificate validation and CMS. The `full`
  native build does the same for ML-DSA-44, ML-DSA-65 and ML-DSA-87.

## Quick Start

From the 5.0.0 source root on Linux or macOS, use a C compiler, CMake 3.24+
and the .NET 8 SDK or newer. These commands create a temporary local package feed
and console project.

```sh
work=$(mktemp -d)
cmake -S . -B "$work/native" -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_SHA256=ON
cmake --build "$work/native" --target tiny-crypto-c-ffi
dotnet pack bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj -c Release -o "$work/feed"
dotnet new console -o "$work/demo" --no-restore
dotnet add "$work/demo" package OpenPhysical.TinyCryptoNet --version 5.0.0 \
  --source "$work/feed" --package-directory "$work/packages"
```

The demo targets the .NET version of your SDK. The package holds an assembly for each
supported version up to that one.

Replace `$work/demo/Program.cs` with this example.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

int size = Digest.GetSize(DigestAlgorithm.Sha256);
if (size == 0)
    throw new NotSupportedException("Enable SHA-256 in the native library.");
byte[] digest = new byte[size];
int written = Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, digest);
Console.WriteLine(Convert.ToHexString(digest.AsSpan(0, written)));
```

The digest goes into a normal byte array. `AsSpan(0, written)` selects the
bytes the library wrote without copying them. You can reuse the same array
for the next message once you finish reading the digest.

Build and run in the same shell.

```sh
dotnet build "$work/demo" --no-restore -o "$work/app"
ext=so
if [ "$(uname -s)" = Darwin ]; then ext=dylib; fi
cp -L "$work/native/libtiny-crypto-c-ffi.$ext" "$work/app/"
dotnet "$work/app/demo.dll"
```

The program prints the SHA-256 digest of the UTF-8 bytes of `abc`.

```text
BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD
```

On Windows, place `tiny-crypto-c-ffi.dll` beside the application. The binding
checks host ABI 5 and native record layouts on first use. A mismatch raises
`PlatformNotSupportedException`.

The package contains the managed assembly. Deploy a native library built for the target
platform with your application. To keep it elsewhere, select it by absolute path before the
first call:

```csharp
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string path = "/opt/example/lib/libtiny-crypto-c-ffi.so";
if (File.Exists(path))
    NativeLibraryLocation.Use(path);
```

## API Reference

Use each stateful object from one thread at a time. A call that overlaps another on the same
instance, including one made from its callback, throws `InvalidOperationException`. The trust and
TWIC list stores serialize their own calls.

The package includes `OpenPhysical.TinyCryptoNet.xml` with parameter, return value and
exception documentation. See the
[host API guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/ffi.md#net)
for profiles, error handling and installed client tests.

- Use `Digest.GetSize` and `IncrementalDigest.GetSize` to check one-shot
  and streaming availability separately. Zero means disabled.
- Use `Fascn.Read`, `Chuid.Read` and `PivSecurity.Read` for parsing.
  Use `Validation.ValidateCertificate`, `Validation.ValidateCardCertificate`
  and `Validation.ValidateCms` for trust decisions.
- Dispose streaming and session objects with `using`. A successful
  `IncrementalDigest.Finish` consumes the current message.

For the same digest in two chunks, replace `Program.cs` with the following
and repeat the build and run commands.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

using var hash = new IncrementalDigest(DigestAlgorithm.Sha256);
hash.AppendData("a"u8);
hash.AppendData("bc"u8);
byte[] digest = new byte[hash.HashLengthInBytes];
int written = hash.Finish(digest);
Console.WriteLine(Convert.ToHexString(digest.AsSpan(0, written)));
```

`ValidationTrust.MaxDepth` and `PathPolicy.MaxDepth` limit the intermediates below the anchor.
The default null sets no limit and 0 requires the anchor to issue the target.

Certificate validation applies every default check. `PathExceptions` flags on
`ValidationTrust.Exceptions`, `PathPolicy.Exceptions` or `VerifyOcsp` accept certificates the
defaults reject, so set only what your certificates need. See
[Exceptions](../../docs/x509-path.md#exceptions).

`PathFlags` add requirements. `ValidationTrust.PolicyFlags` takes `RequireExplicitPolicy`,
`InhibitMapping` and `InhibitAnyPolicy`, and `PathPolicy.Flags` takes every member. Set
`RequireExplicitPolicy` to make `InitialPolicies` binding on every chain.
`ValidationTrust.AnchorLists` reads each anchor as a DER TrustAnchorList and keeps its controls.

### Card link, random bits and stores

`PivLink` drives a card through a `PivTransmit` callback that writes response data followed by SW1
and SW2. Select `PivApplication.Twic` for a TWIC application. `Validation.ValidateCardCertificate`
takes the TWIC policy as a separate choice. A card status other than success raises
`PivCardStatusException`. A retry floor that stops a PIN from being sent raises
`PivRefusedException`. `Validation.CheckPivCard` and `PivLink.ProveKeys` take a `PivCardEvidence`
with a content signer trust, objects read before secure messaging and stapled OCSP responses.

`Drbg` is an SP 800-90A generator seeded by the system random source or your `DrbgEntropy` callback.
`X509TrustStore` and `TwicCclStore` hold trust records and TWIC cancellation lists in fixed storage.
Stage an update with `Prepare`, publish it against the revision you read, and take a `Reader` for
each decision.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

using var rng = new Drbg();
byte[] token = new byte[32];
rng.Fill(token);

using var cancelled = new TwicCclStore(slots: 2, recordsPerSlot: 16);
byte[] listed = new byte[25];
listed[24] = 1;
using (var update = cancelled.Prepare(0, listed, publishedAt: 100, receivedAt: 101))
    update.Publish(0);
using var reader = cancelled.Acquire();
Console.WriteLine(reader!.Contains(listed, maxReads: 8));
```

### Errors and callbacks

Argument mistakes raise `ArgumentException`, exhausted work or capacity `OverflowException`, and
operations the native build lacks `NotSupportedException`. A call the object is in no state for
raises `InvalidOperationException`, and `PeerMatches` and `SmPeerMatches` return false while no
peer is confirmed. Rejected RSA keys and failed OAEP
checks raise `CryptographicException`. Channel classes raise `Scp03Exception`, `Scp11Exception`,
`ScpTdeaException` or an OSDP exception for protocol failures. An exception thrown inside your
transport, entropy or authorization callback reaches the caller unchanged.
Protocol and validation exceptions report the host result as `NativeStatus`. Security levels use
`ScpSecurityLevel`.

## Footguns and deprecated algorithms

Operations that are actively dangerous carry `[Experimental]`, so using one is a build error until
the application suppresses that one diagnostic. The native library also needs the matching switch,
and throws `NotSupportedException` without it. `Footguns.Enabled` reports the switches of the loaded
library. [Footguns in .NET](../../docs/footguns-dotnet.md) shows each one.

| Diagnostic | Surface                                       | Native switch                              |
| ---------- | --------------------------------------------- | ------------------------------------------ |
| `TCFG001`  | Tags below 8 bytes: the methods of `Footguns` | `TC_FOOTGUN_SHORT_TAGS`                    |
| `TCFG004`  | `Rsa.RawPublic` and `RsaOperation.Private`    | `TC_FOOTGUN_RSA_RAW`                       |
| `TCFG005`  | `AeadMode.EaxPrime`                           | `TC_FOOTGUN_EAX_PRIME`                     |
| `TCFG007`  | `ChuidProfile.TwicUnsigned`                   | `TC_FOOTGUN_UNSIGNED_CHUID`                |
| `TCFG008`  | `SigningCertificateRule.Unchecked`            | `TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE` |

One-key DES keys, weak DES keys and CITE test identifiers have no separate members. The library
accepts them only with `TC_FOOTGUN_SINGLE_DES`, `TC_FOOTGUN_DES_WEAK_KEYS` and
`TC_FOOTGUN_CITE_TEST_OIDS`.

```xml
<PropertyGroup>
  <!-- C12.22 EAX-prime, forgeable four-byte tag. -->
  <NoWarn>$(NoWarn);TCFG005</NoWarn>
</PropertyGroup>
```

Deprecated algorithms carry `[Obsolete]` with their own diagnostic ID.

| Diagnostic | Algorithm            |
| ---------- | -------------------- |
| `TCDEP001` | SHA-1 and HMAC-SHA-1 |
| `TCDEP002` | MD5                  |
| `TCDEP003` | DES and TDEA         |
| `TCDEP004` | Blowfish             |
| `TCDEP005` | P-192                |
| `TCDEP006` | SCP01                |
| `TCDEP007` | SCP02                |

1024-bit RSA is deprecated, and P-384, P-521, RSA-3072 and RSA-4096 are transitional. The
[class table](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/configuration.md#footgun-switches-and-algorithm-classes)
gives the reason and source for each.

## Comparison

| Library                                                                                                                | Typical uses                                                                    | Deployment footprint                                                                                            |
| ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| OpenPhysical.TinyCryptoNet                                                                                             | Share C implementations of SCP03, SCP11, OSDP and AN10922 with embedded clients | Managed assembly plus a native build for each OS and architecture. CMake selects operations and key sizes.      |
| [System.Security.Cryptography](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography) | Hashes, symmetric encryption and signatures using .NET APIs                     | Included in .NET. Algorithm availability depends on the underlying OS libraries.                                |
| [Bouncy Castle .NET](https://www.bouncycastle.org/documentation/documentation-c/)                                      | CMS, OpenPGP, TLS and X.509 certificate generation                              | Add the [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography/) managed package. |

When you compare deployment sizes, include the application and every native
library it needs on the target system.

## License

The package includes the project's [GPL-2.0-or-later license][license]
and its additional permission for linking Espressif ESP-IDF libraries.

[license]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/LICENSE
