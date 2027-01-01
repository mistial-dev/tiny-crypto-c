<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Reproduce the embedded measurements

Use a full [checkout](building.md#choose-a-source-package). The
[resource report](benchmarks.md) combines two independent inputs. The board builds
measure linked flash and static memory. The Cortex-M4 program counts instructions in an
emulator. Neither procedure needs a connected board.

## Uno and Pico 2 resource measurements

Use Linux for byte-for-byte comparisons with the published report. The macOS build of
the AVR compiler can produce different linked sizes. In a Python virtual environment,
install the tools and check out the Pico SDK at the revision used by
[the measurement script](../tools/benchmark_report.py).

```sh
python3 -m pip install platformio==6.1.19
pio pkg install --global --tool platformio/toolchain-gccarmnoneeabi@1.120301.0
git clone https://github.com/raspberrypi/pico-sdk.git build-tools/pico-sdk
git -C build-tools/pico-sdk checkout --detach 079c6f39023649b154152db30f1d781e884879bc
make benchmark-report-check
```

For an existing Pico SDK 2.3.1 checkout, set `PICO_SDK_PATH` to its root. For an existing
Arm GCC 12.3.Rel1 installation, set `PICO_TOOLCHAIN_PATH` to its `bin` directory.
PlatformIO installs the Uno platform and AVR packages during measurement.

Use `make benchmark-report` to update the report. Both Make targets validate the fixtures
on the host, build the board programs and render the stored Cortex-M4 counts.
The check allows resource-table measurements to vary by 2% or 64 bytes, whichever is larger;
it still requires the same cases, build settings, instruction counts and board capacity limits.
To render saved board measurements without cross-compiling, use a `resources.json`
from the same revision and write the preview to a separate path.

```sh
python3 tools/benchmark_report.py --input build-benchmark-report/resources.json \
  --output build-benchmark-report/preview.md
```

## Cortex-M4 instruction counts

Use Arm GNU 13.3.Rel1 and QEMU 11.0.2. The host needs a C compiler, matching QEMU plugin
headers, `pkg-config` and GLib development headers. The [runner](../tools/sbox_benchmark.py)
uses `-mcpu=cortex-m4 -mthumb -Os`, section garbage collection and no LTO. It runs the
`mps2-an386` machine and compares every ciphertext with a stored OpenSSL reference.

Run `python3 tools/sbox_benchmark.py` to compare all modes with the
[recorded counts](../benchmarks/cortex_m4/instructions.json). To replace the counts and
refresh the report, run the following commands with both toolchains available.

```sh
python3 tools/sbox_benchmark.py --write
make benchmark-report
```

To compare fast AES-128 CBC with `TC_AES_WIDE_OPS` off and on, run the following
command. This mode cannot be combined with `--write`. The default run still checks
all seven original counts with wide AES rounds disabled.

```sh
python3 tools/sbox_benchmark.py --compare-wide
```

The fixture treats the same 256 ascending bytes as plaintext for encryption and
ciphertext for decryption. Each operation includes key and IV setup and checks
the result against an independent OpenSSL reference. The counts are guest
instructions. Device cycles depend on the target and memory system. Compare
[linked flash and caller storage](flipper-resources.md#fast-aes-comparison)
before selecting wide operations.

## Keep unused operations out of an embedded image

For a GNU Arm firmware target named `firmware`, enable split sections before
adding the library, then turn on linker garbage collection for the application.

```cmake
set(TINY_CRYPTO_BUILD_SPLIT_SECTIONS ON CACHE BOOL "Split library functions and data")
add_subdirectory(lib/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
target_link_options(firmware PRIVATE -Wl,--gc-sections)
```

Run `bash tests/arm_sections.sh` with the PlatformIO Arm toolchain above on
`PATH`. It builds the same desktop configuration with Unicode name matching
disabled, first without split sections and then with them. Both links use
garbage collection. The check compares the generated feature headers, enforces
separate flash budgets for SHA-256, SHA-512 and X.509 name equality, and confirms
a configured AES block callback survives the final link.
