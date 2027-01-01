<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Sizes on RP2350 and STM32WB55

tiny-crypto-c is a full cryptography library that links only the functions your program
calls. These tables show what that costs on the RP2350 (Raspberry Pi Pico 2) and the
STM32WB55 (Flipper Zero). A SHA-256 digest takes about 2 KiB of flash. The PIV card
check, which pulls in certificates, CMS and revocation, takes about 196 KiB.

The numbers are link-time sizes. The programs' checks and the stack figures come from QEMU.
Nothing here ran on a board, and nothing measures speed.

## RP2350

<!-- sizes:rp2350-arm -->

### RP2350, Cortex-M33

`arm-none-eabi-gcc (15:14.2.rel1-1) 14.2.1 20241119`

`-std=c99 -mcpu=cortex-m33 -mthumb -march=armv8-m.main+fp+dsp -mfloat-abi=softfp -mcmse -Os`

| Program                                                         |   Flash | Program constants | Static RAM | Stack |
| --------------------------------------------------------------- | ------: | ----------------: | ---------: | ----: |
| Empty program (startup only)                                    |     100 |                 0 |          0 |     8 |
| SHA-256                                                         |   2,120 |                 0 |        180 |   492 |
| SHA-256 and HMAC-SHA-256 (`sha256-hmac`)                        |   3,676 |               114 |          0 |   756 |
| HKDF-SHA-256 (`examples/hkdf.c`)                                |   3,756 |                66 |          0 |   964 |
| AES-128 ECB (`aes128-ecb`)                                      |   1,800 |                65 |          0 |   384 |
| AES-128 CMAC (`aes128-cmac`)                                    |   2,824 |                48 |          0 |   848 |
| AES-128 GCM, bitwise GHASH                                      |   3,676 |                 0 |        180 |   656 |
| HMAC-DRBG with SHA-256                                          |   4,664 |                24 |        356 |   756 |
| ECDSA P-256 verify (`p256-verify`)                              |   4,668 |               161 |          0 | 1,572 |
| ECDH P-256, public key and shared secret                        |   4,744 |                 0 |      1,052 |   660 |
| Signed image check, P-256 (`examples/signed_image.c`)           |   6,328 |                97 |      1,168 |   604 |
| RSA-2048 PKCS #1 v1.5 verify                                    |   6,108 |             1,125 |      2,344 |   556 |
| DESFire primitives (`desfire`)                                  |   7,612 |               212 |          0 | 1,192 |
| SCP03 host and card (`examples/scp03_exchange.c`)               |  10,260 |               100 |      1,024 | 1,160 |
| OSDP Secure Channel (`examples/osdp_sc_exchange.c`)             |   5,596 |               601 |          0 | 1,880 |
| PIV secure messaging CS2, handshake and message                 |  24,056 |               388 |      2,004 | 1,716 |
| X.509 path validation, P-256 (`examples/x509_client.c`)         | 106,720 |             1,299 |      9,912 | 3,092 |
| The same, comparing ASCII names only (`TC_X509_NAME_UNICODE=0`) |  51,364 |             1,299 |      9,912 | 3,092 |
| PIV card read and check (`piv` target)                          | 200,616 |                44 |          - |     - |

<!-- /sizes:rp2350-arm -->

The RP2350 also has two Hazard3 RISC-V cores. These figures use the Pico SDK's
RISC-V GCC and QEMU.

<!-- sizes:rp2350-riscv -->

### RP2350, Hazard3 RISC-V

`riscv32-pico-elf-gcc (g40a0c160a) 16.1.0`

`-std=c99 -march=rv32imac_zicsr_zifencei_zba_zbb_zbs_zbkb -mabi=ilp32 -mstrict-align -Os`

| Program                                                         |   Flash | Program constants | Static RAM | Stack |
| --------------------------------------------------------------- | ------: | ----------------: | ---------: | ----: |
| Empty program (startup only)                                    |      96 |                 0 |          0 |     4 |
| SHA-256                                                         |   2,000 |                 0 |        180 |   488 |
| SHA-256 and HMAC-SHA-256 (`sha256-hmac`)                        |   3,612 |               114 |          0 |   808 |
| HKDF-SHA-256 (`examples/hkdf.c`)                                |   3,740 |                69 |          0 |   952 |
| AES-128 ECB (`aes128-ecb`)                                      |   1,904 |                65 |          0 |   404 |
| AES-128 CMAC (`aes128-cmac`)                                    |   2,408 |                48 |          0 |   868 |
| AES-128 GCM, bitwise GHASH                                      |   3,480 |                 0 |        180 |   644 |
| HMAC-DRBG with SHA-256                                          |   4,948 |                24 |        360 |   728 |
| ECDSA P-256 verify (`p256-verify`)                              |   4,556 |               161 |          0 | 1,560 |
| ECDH P-256, public key and shared secret                        |   4,744 |                 0 |      1,052 |   616 |
| Signed image check, P-256 (`examples/signed_image.c`)           |   6,472 |                97 |      1,168 |   584 |
| RSA-2048 PKCS #1 v1.5 verify                                    |   6,120 |             1,125 |      2,344 |   520 |
| DESFire primitives (`desfire`)                                  |   8,064 |               212 |          0 | 1,268 |
| SCP03 host and card (`examples/scp03_exchange.c`)               |  10,256 |               100 |      1,024 | 1,300 |
| OSDP Secure Channel (`examples/osdp_sc_exchange.c`)             |   5,380 |               563 |          0 | 1,924 |
| PIV secure messaging CS2, handshake and message                 |  25,612 |               392 |      2,008 | 1,780 |
| X.509 path validation, P-256 (`examples/x509_client.c`)         | 108,316 |             1,299 |      9,940 | 3,108 |
| The same, comparing ASCII names only (`TC_X509_NAME_UNICODE=0`) |  52,404 |             1,299 |      9,940 | 3,108 |
| PIV card read and check (`piv` target)                          | 207,484 |                44 |          - |     - |

<!-- /sizes:rp2350-riscv -->

## STM32WB55

<!-- sizes:stm32wb55 -->

### STM32WB55 (Flipper Zero), Cortex-M4F

`arm-none-eabi-gcc (15:14.2.rel1-1) 14.2.1 20241119`

`-std=gnu17 -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16 -Os`

| Program                                                         |   Flash | Program constants | Static RAM | Stack |
| --------------------------------------------------------------- | ------: | ----------------: | ---------: | ----: |
| Empty program (startup only)                                    |     100 |                 0 |          0 |     8 |
| SHA-256                                                         |   2,192 |                 0 |        180 |   492 |
| SHA-256 and HMAC-SHA-256 (`sha256-hmac`)                        |   3,752 |               114 |          0 |   756 |
| HKDF-SHA-256 (`examples/hkdf.c`)                                |   3,828 |                66 |          0 |   964 |
| AES-128 ECB (`aes128-ecb`)                                      |   1,796 |                65 |          0 |   384 |
| AES-128 CMAC (`aes128-cmac`)                                    |   2,896 |                48 |          0 |   848 |
| AES-128 GCM, bitwise GHASH                                      |   3,744 |                 0 |        180 |   656 |
| HMAC-DRBG with SHA-256                                          |   4,736 |                24 |        356 |   756 |
| ECDSA P-256 verify (`p256-verify`)                              |   4,740 |               161 |          0 | 1,572 |
| ECDH P-256, public key and shared secret                        |   4,816 |                 0 |      1,052 |   660 |
| Signed image check, P-256 (`examples/signed_image.c`)           |   6,400 |                97 |      1,168 |   604 |
| RSA-2048 PKCS #1 v1.5 verify                                    |   6,176 |             1,125 |      2,344 |   556 |
| DESFire primitives (`desfire`)                                  |   7,684 |               212 |          0 | 1,192 |
| SCP03 host and card (`examples/scp03_exchange.c`)               |  10,332 |               100 |      1,024 | 1,160 |
| OSDP Secure Channel (`examples/osdp_sc_exchange.c`)             |   5,668 |               601 |          0 | 1,880 |
| PIV secure messaging CS2, handshake and message                 |  24,116 |               388 |      2,004 | 1,716 |
| X.509 path validation, P-256 (`examples/x509_client.c`)         | 106,804 |             1,299 |      9,912 | 3,092 |
| The same, comparing ASCII names only (`TC_X509_NAME_UNICODE=0`) |  51,448 |             1,299 |      9,912 | 3,092 |
| PIV card read and check (`piv` target)                          | 200,708 |                44 |          - |     - |

<!-- /sizes:stm32wb55 -->

## Reading the tables

- **Flash** is every section stored in the image: code, constants and initialized data.
- **Program constants** is the part of flash holding the program's own keys, messages and
  certificates. It reads 0 where a program builds its inputs at run time.
- **Static RAM** is initialized data plus BSS, including the buffers and workspaces the
  program declares as static. The X.509 programs declare an 8 KiB arena.
- **Stack** is the deepest use observed in one run under QEMU. Other inputs and your own
  callers and interrupts add to it.
- **-** marks a program that is linked and never run. The PIV card check has stub transport
  and trust sources. It needs at least 12 KiB of thread stack, a figure
  [derived statically](flipper-resources.md#piv-card-check-and-security-validation) for
  Cortex-M4.

Every image holds [`startup.c`](../tools/embedded_sizes/startup.c): an initial stack
pointer, a reset function that prepares the FPU, `.data` and `.bss`, and a call to `main`.
The empty program shows its cost. A product adds its SDK runtime, clock setup, drivers and
the rest of its vector table. The newlib-nano and libgcc routines the code calls are
included. Flipper firmware loads an application with its own runtime.

Unicode name comparison accounts for most of the X.509 path size. Set
[`TC_X509_NAME_UNICODE=0`](configuration.md) when your certificate names are ASCII.

Each program takes its code from the repository: the public [examples](examples.md), the
[Flipper preset probes](flipper.md), the [benchmark bodies](benchmarking.md) and the AVR
resource profiles. [`embedded_size_cases.py`](../tools/embedded_size_cases.py) names the
source and the feature selection of each row.

## Reproduce

You need Python 3, CMake, `arm-none-eabi-gcc` with newlib-nano and `qemu-system-arm`.
Run from a full checkout.

```sh
python3 tools/measure_embedded_sizes.py --run
python3 tools/measure_embedded_sizes.py --run --case sha256 --build-dir build/sizes
python3 tools/measure_embedded_sizes.py --run --update-doc
python3 tools/measure_embedded_sizes.py --run --check
python3 tests/test_embedded_sizes.py
```

`--run` fails when a program reports failure or faults. The example and Flipper probe
rows compare against known answers. The benchmark and AVR profile rows check status
values. `--build-dir` keeps the images for `arm-none-eabi-nm` and `objdump`.
`--resource-profile micro`, `mini` or `desktop` measures a
[resource profile](configuration.md). The tables above use the library's defaults. `-j`
sets how many compilers run at once, two by default.
`--check` compares sizes only when the compiler matches the version recorded above;
it still checks program names when the compiler differs. The pre-release run also
checks every program against independent [flash, RAM and stack ceilings](../tests/budgets/embedded.json)
with `--budget tests/budgets/embedded.json`. A compiler change cannot bypass those limits.
Review measurements on embedded targets before raising a ceiling.

For Hazard3, put the Pico SDK's RISC-V GCC on `PATH` or name it with `--riscv-cc`, and
install `qemu-system-riscv32`.

```sh
python3 tools/measure_embedded_sizes.py --run --target rp2350-riscv
python3 tools/measure_embedded_sizes.py --run --check \
  --budget tests/budgets/embedded.json \
  --target rp2350-arm --target stm32wb55 --target rp2350-riscv
```

## Use it with the Pico SDK

[`examples/pico`](../examples/pico) builds the
[signed image check](../examples/signed_image.c) for a Pico 2. The important part of its
`CMakeLists.txt`, after `pico_sdk_init()`:

```cmake
set(TINY_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(TINY_CRYPTO_BUILD_SPLIT_SECTIONS ON CACHE BOOL "" FORCE)
set(TINY_CRYPTO_ENABLE_SHA256 ON CACHE BOOL "")
set(TINY_CRYPTO_ENABLE_EC ON CACHE BOOL "")
set(TINY_CRYPTO_EC_ENABLE_P256 ON CACHE BOOL "")
add_subdirectory(path/to/tiny-crypto-c tiny-crypto-c)
target_link_libraries(your_program PRIVATE tiny-crypto-c pico_stdlib)
```

Build it with Pico SDK 2.3.1. On Debian and Ubuntu, also install
`libstdc++-arm-none-eabi-newlib`, which the SDK needs to link. The program prints its
result on UART0 and lights the LED.

```sh
export PICO_SDK_PATH=/path/to/pico-sdk
cmake -S examples/pico -B build/pico2
cmake --build build/pico2
```

Add `-DPICO_PLATFORM=rp2350-riscv` for the RISC-V cores. To build the ELF without
`picotool`, add `-DPICO_NO_PICOTOOL=1`. A Pico image also holds the SDK runtime, so it is
larger than the rows above.

The [configuration reference](configuration.md) lists every switch, and
[application targets](targets.md) selects a whole protocol at once.

## Use it on the Flipper Zero

Follow the [Flipper package guide](flipper.md). Its
[resource checks](flipper-resources.md) measure each preset with the uFBT compiler and
enforce size limits. This page uses a different compiler and startup code, so its preset
rows are not direct substitutes for the SDK measurements.
