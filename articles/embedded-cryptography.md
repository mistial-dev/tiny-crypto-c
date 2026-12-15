# Embedded cryptography under flash and RAM limits

Start with the decision your firmware has to make. A bootloader that verifies
a signed image needs the image hash, the signature verifier and a trusted
public key. The release system holds the private key and signs the image.
Keeping those jobs separate lets you leave key generation and signing out
of the bootloader.

## Choose the operations

Suppose the release system signs the SHA-256 digest of a firmware image
using ECDSA on P-256. Write down the exact bytes covered by the signature,
the signature encoding and the source of the verification key. Stream those
bytes through SHA-256, then pass the resulting digest to the prehashed
verifier. Passing that digest to a message-hashing interface would hash it
twice. Include an image with one changed byte in your tests.

You can run the same checks in your host tools. Compare results using
the same inputs before measuring the firmware build.

| Firmware task | Feature selection | Firmware and host guides |
| --- | --- | --- |
| Check the signed image above | SHA-256 and P-256 ECDSA verification | [C](/c/ec/) · [C++](/cpp/ec/) · [Rust](/rust/ec/) · [Python](/python/ec/) · [.NET](/dotnet/ec/) |
| Protect a packet and authenticate its header | AES-GCM with the protocol's key width and tag length | [C](/c/aead/) · [C++](/cpp/aead/) · [Rust](/rust/aead/) · [Python](/python/aead/) · [.NET](/dotnet/aead/) |
| Derive independent traffic keys from a shared secret | HKDF with the protocol's hash and distinct context strings | [C](/c/hkdf/) · [C++](/cpp/hkdf/) · [Rust](/rust/hkdf/) · [Python](/python/hkdf/) · [.NET](/dotnet/hkdf/) |

If the update includes a signing certificate, decide how to establish trust
in that certificate. [X.509 path validation](/pki/) adds issuer checks,
policy decisions and scratch storage to the verification budget.

## Match the build to the target

The default C build enables AES-128 CTR and SHA-256. Use the
[operation switches](/configuration/#select-operations) for a short list of
features. For a protocol with several dependencies, start with an
[application target](/targets/) such as `piv` or `twic`.

The [resource profile](/configuration/#resource-profiles) also affects how
the code runs. Compare `micro`, which uses byte-sized arithmetic limbs for
EC and RSA, with `mini`, which uses native arithmetic. Keep the operation
list and compiler settings fixed for that comparison. Use the same headers
and configuration for the library and every caller that allocates a context.

- **Arduino and PlatformIO.** Start with the [PlatformIO build](/building/#platformio)
  and measure the linked sketch with the board and toolchain you ship.
- **Flipper Zero.** Pin the [slim source package](/flipper/#pin-a-slim-release)
  and build the matching probe. The Flipper `desfire` preset covers the
  primitives used directly by dfc-core. The CMake `desfire` target also
  enables AES ECB, CMAC, AN10922 and CRC.
- **ESP32-P4.** Use the [ESP-IDF component guide](/esp32-p4/) to select
  operations and check the final application image.
- **Rust firmware.** The [safe Rust crate](/rust/) starts with an empty
  feature set. Inspect the combined Cargo features and the native build
  report before measuring your `no_std` application.

## Read a memory report

The [Cortex-M4 probe report](/flipper-resources/#reading-the-numbers) gives
the `sha256-hmac` probe 3,244 bytes of flash and zero bytes of static RAM
with Arm GCC 12.3.1 at `-Os`. Its largest reported stack frame is 232 bytes.
The zero in the static column tells you where to look next. The compiler
placed local storage on the stack, and several frames can be live at once.

1. Check the linked image for unused code and tables. Record flash and
   static RAM separately.
2. Follow the deepest chain of calls, including callbacks. Account for
   any input buffers and workspaces that remain live during those calls.
   Count a shared workspace once.
3. Measure peak stack use on the target with the largest accepted input
   and with an input that fails late in verification.

Use the [benchmark instructions](/benchmarking/) to reproduce the
[board measurements](/benchmarks/). Compare builds of the same operation
on the same hardware. A Cortex-M4 instruction count and an Arduino sketch
size answer different questions.
