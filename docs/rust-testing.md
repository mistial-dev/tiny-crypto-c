<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Test Rust on a host or Pico

## Run the host checks

Run these commands from the repository root to test the minimum supported
Rust version, a mixed-feature build, and the API examples.

```sh
cargo +1.85.0 test --locked --workspace --all-features
cargo +1.85.0 test --locked -p tiny-crypto-rust --features aes128-cmac-generate,aes256-cmac-verify
cargo +1.85.0 doc --locked -p tiny-crypto-rust --all-features --no-deps
```

The mixed CMAC test exercises AES-128 generation and AES-256 verification.
Its compile-fail doctest checks that the AES-128 verifier stays out of the build.

### Run the extended tests

The routine suite covers feature selection, borrowing, buffer bounds,
streaming, errors, and small known-answer tests. Run it alongside the
checked-in corpora and RSA-4096 key generation from a full checkout. The
extended ECDSA replay also needs `python3` on Unix or `python` on Windows.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked --workspace --all-features -- --include-ignored
```

Run only the extended tests with the command used by pre-release CI.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked -p tiny-crypto-rust --all-features --tests -- --ignored
```

In GitHub Actions, choose **CI → Run workflow**, select the branch, and
enable `pre_release`. The full suite runs the extended Rust tests on Linux,
macOS, and Windows. A `v*` tag triggers the same checks.

Use a test filter when you only need one corpus. The AES-EAX replay uses the
same Wycheproof vectors as the C tests. It checks sealing, opening, and
output cleanup after tag failure at all three key sizes.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked -p tiny-crypto-rust --all-features \
  --test aes_mode_vectors aes_eax_appendix_g_and_wycheproof -- --ignored
```

Use `nist_aes_kw_kwp_vectors` as the filter for the CAVP wrap and unwrap
vectors for KW and KWP at all three AES key sizes.

## Run AES-128 on Pico or Pico 2

The firmware example calls the Rust AES-128 known-answer check from the Pico SDK's startup
code. The onboard LED stays lit on success and blinks on a mismatch. UART0 also reports the
result on GPIO 0 at 115200 baud. Use a Pico or Pico 2 with a GPIO LED.

Install the Pico SDK, the matching cross compiler, `picotool`, CMake, and libclang. Set
`PICO_SDK_PATH` to the SDK checkout. Choose the board, SDK platform, and Rust target below.
The Pico SDK uses the soft-float calling convention on RP2350 Arm. [Pico SDK](https://github.com/raspberrypi/pico-sdk)

| Board   | SDK platform   | Rust target                    |
| ------- | -------------- | ------------------------------ |
| `pico`  | `rp2040`       | `thumbv6m-none-eabi`           |
| `pico2` | `rp2350-arm-s` | `thumbv8m.main-none-eabi`      |
| `pico2` | `rp2350-riscv` | `riscv32imac-unknown-none-elf` |

For Hazard3, set `PICO_TOOLCHAIN_PATH` to the RP2350 RISC-V toolchain's `bin` directory.
Export `PICO_GCC_TRIPLE=riscv32-pico-elf` so the SDK selects that compiler.
Set `CC_riscv32imac_unknown_none_elf` and `CXX_riscv32imac_unknown_none_elf` to the full paths of
its `riscv32-pico-elf-gcc` and `riscv32-pico-elf-g++`. [Pico toolchain releases](https://github.com/raspberrypi/pico-sdk-tools/releases)

From the repository root, set the first three variables to match your board.

```sh
board=pico
platform=rp2040
target=thumbv6m-none-eabi
build="build-pico-rust/$platform"

rustup target add "$target"
cargo build --locked -p tiny-crypto-rust --release --target "$target" --target-dir target \
  --no-default-features --features aes128-block-encrypt --example pico-aes128
cmake -S bindings/rust/safe/examples/pico -B "$build" \
  -DPICO_BOARD="$board" -DPICO_PLATFORM="$platform" \
  -DTC_RUST_ARCHIVE="$PWD/target/$target/release/examples/libpico_aes128.a"
cmake --build "$build"
picotool uf2 convert "$build/tiny-crypto-rust-pico.elf" \
  "$build/tiny-crypto-rust-pico.uf2" --family "$platform"
```

Add `--abs-block` to the conversion command on RP2350 to include the SDK's RP2350-E10
workaround. Copy the UF2 to a development board in BOOTSEL mode and check the LED after it
restarts. Pre-release CI links the three firmware configurations and checks the linked
AES-128 entry point. [Pico SDK UF2 packaging](https://github.com/raspberrypi/pico-sdk/blob/master/tools/CMakeLists.txt)

## RP2040 and RP2350 link probes

Install the corresponding Rust target, Arm GNU Toolchain, CMake, and libclang. From the
repository root, build the probe with either `thumbv6m-none-eabi` (RP2040) or
`thumbv8m.main-none-eabihf` (RP2350 Arm).

```sh
cargo rustc -p tiny-crypto-rust --release --target thumbv6m-none-eabi \
  --no-default-features --features aes128-block-encrypt --example aes128-link -- \
  -C "link-arg=-T$PWD/bindings/rust/safe/examples/aes128-link.ld"
```

The probe links an AES-128 encryption known-answer check at the board's XIP address.
Use a board runtime or debugger to set up the stack before calling its entry point.
CI checks a 416-byte entry frame limit for each Arm AES-128 probe and a 144-byte
limit for the Cortex-M4F KBKDF probe. The check counts register saves and local
stack allocation in the named Rust function. Budget callees, the caller, and
interrupt handlers separately.

For RP2350 Hazard3, use the `riscv32imac-unknown-none-elf` Rust target. Point
`CC_riscv32imac_unknown_none_elf` and `CXX_riscv32imac_unknown_none_elf` at the RP2350
toolchain's `riscv32-pico-elf-gcc` and `riscv32-pico-elf-g++`. Replace the Arm target in the
command with the RISC-V target. [Raspberry Pi toolchain releases](https://github.com/raspberrypi/pico-sdk-tools/releases)

The `gcm-mixed-link` example checks AES-128 seal and AES-256 open known answers.
Run it on a development host with:

```sh
cargo run -p tiny-crypto-rust --features aes128-gcm-seal,aes256-gcm-open --example gcm-mixed-link
```

To link it for the boards above, use that feature pair and example in the
`cargo rustc` command. Append `-C link-arg=-e -C link-arg=tc_gcm_mixed_probe`
after the linker script argument. Pre-release CI checks the linked probe
against an 8 KiB flash ceiling and a zero static RAM ceiling.

The `kbkdf-counter-link` example checks fixed-input encoding and one
HMAC-SHA-256 counter-mode derivation. Run it on a development host with:

```sh
cargo run -p tiny-crypto-rust --features kbkdf-hmac-sha256-counter,kbkdf-fixed-input --example kbkdf-counter-link
```

To link it on either RP chip or Cortex-M4F (`thumbv7em-none-eabihf`), use
those features and the example in the `cargo rustc` command and append
`-C link-arg=-e -C link-arg=tc_kbkdf_counter_probe`. Pre-release CI checks
the 8 KiB flash ceiling, zero static RAM, and linked native symbols.

## Check stack use on Cortex-M4

Pre-release CI runs AES, GCM, KBKDF, DRBG, P-256 verification, and RSA probes
in QEMU. The runner fills unused stack with a pattern and checks the deepest
write by each probe and its callees. It measures the exercised paths with
interrupts disabled. Include unwritten reservations and your application's
call and interrupt paths when sizing a device stack.

With the Arm GNU Toolchain, QEMU, and the `thumbv7em-none-eabihf` target for
Rust 1.85.0 installed, run the same checks locally:

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_probe_stack.py
```

Use `qemu-system-riscv32` and the Hazard3 toolchain above to check the
RP2350 RISC-V build. QEMU runs the AES-128 and P-256 known answers on a
generic RV32 machine. Use the Pico firmware example for a board test.

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_probe_stack.py --rv32
```
