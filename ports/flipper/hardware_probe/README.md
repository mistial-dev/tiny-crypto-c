<!-- SPDX-FileCopyrightText: The CORE Group -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Flipper AES1 device probe

Build this app twice from the same checkout: once with software AES, and once
with the AES1 adapter. The app checks NIST ECB/CBC and RFC 4493 CMAC vectors,
checks that the direct AES1 hook rejects AES-192 without changing its block,
and measures five 2048-byte protect-style operations. Each timed operation
encrypts 129 CBC blocks and authenticates 130 CMAC blocks, including a 7-byte
header. The minimum cycle count excludes buffer preparation and result-file
I/O. It includes AES context setup, CBC encryption, the copy into the signed
message, and CMAC. Use the same firmware and SDK for both runs.

From the repository root, replace `MODE` with `sw` or `hw`:

```sh
MODE=hw
APP_DIR="/private/tmp/tc-aes-probe-$MODE"
mkdir -p "$APP_DIR/lib"
python3 tools/stage_embedded_package.py --flipper "$APP_DIR/lib/tiny-crypto-c"
cp ports/flipper/hardware_probe/application.fam \
  ports/flipper/hardware_probe/tc_aes_probe.c "$APP_DIR/"
python3 tools/select_sources.py --preset desfire \
  --define TC_AES_ENABLE_ECB_ENCRYPT=ON \
  --define TC_AES_ENABLE_CMAC=ON \
  --define TC_AES_CMAC_GENERATE_ONESHOT_WIDTHS=128 \
  --define TC_AES_SBOX_MODE=fast \
  --define TC_AES_HARDWARE_BLOCK=ON \
  --define TC_AES_HARDWARE_CBC_ENCRYPT=ON \
  --define TC_AES_HARDWARE_CBC_MAC=ON --output-dir "$APP_DIR"
cd "$APP_DIR"
ufbt -c
ufbt lint
ufbt launch
```

For the software build, omit the three `TC_AES_HARDWARE_*` defines. Run one
build and device session at a time. uFBT shares its build directory across
apps with the same app ID, so use `ufbt -c` when switching modes. If the USB
CLI does not respond, exit any Flipper app that owns USB and return to the home
screen before launching. `ufbt launch` uploads and starts the app over USB.

After the app exits, use `ufbt cli` and read its result:

```text
storage read /ext/apps_data/tc_aes_probe/result.txt
```

`direct`, `ecb`, `cbc`, `cmac` and `bulk` must each equal `1`. The hardware and
software runs must have identical `cbc_first`, `cbc_last` and `tag` values.
Divide `min_cycles` by 64,000 to obtain milliseconds at 64 MHz. The result is
crypto-path timing, not a complete NFC response measurement. A successful
build or APPCHK does not establish device correctness or the 19.3 ms deadline.

## AES-192 and AES-256 fallback

Stage the library in a separate app directory as above, then copy
`fallback_application.fam` to `application.fam` and `tc_aes_fallback.c` beside
it. Generate either width, then run `ufbt -c`, `ufbt lint`, and `ufbt launch`:

```sh
python3 tools/select_sources.py --preset aes128-ecb \
  --define TC_AES_KEY_BITS=192 \
  --define TC_AES_HARDWARE_BLOCK=ON --output-dir "$APP_DIR"
```

Repeat with `TC_AES_KEY_BITS=256` in a separate app directory. The preset name
sets the ECB operation; the override selects the actual key width. Read
`/ext/apps_data/tc_aes_fallback/result.txt` using `storage read`. Each run
must report `direct_unsupported=1` and `public_ecb=1`.

## Device results, 2026-12-29

Flipper Zero firmware 1.5.1 (`9e810dc3`, built 2026-10-15), uFBT SDK Target 7,
API 88.2. Both throughput builds selected `TC_AES_SBOX_MODE=fast` and used
the same 261-block workload. Each number is the minimum of five DWT cycle
measurements on the device.

| Build                                     | Minimum cycles | Time at 64 MHz | Checks                                   |
| ----------------------------------------- | -------------: | -------------: | ---------------------------------------- |
| Software                                  |      2,564,512 |       40.07 ms | Direct skip, ECB, CBC, CMAC, bulk passed |
| AES1 block and CBC, software CMAC batches |        331,378 |        5.18 ms | Direct hook, ECB, CBC, CMAC, bulk passed |
| AES1 block, CBC and CMAC batches          |         71,311 |        1.11 ms | Direct hook, ECB, CBC, CMAC, bulk passed |

Both builds emitted `cbc_first=7df76b0c1ab899b33e42f047b91b546f`,
`cbc_last=c090733b4a022c439c0910fdacd0461e` and
`tag=db0c956eb58659c62fcb98c1881b5ea8`. Earlier AES1 runs gave 71,366
and 71,412 cycles with the same outputs. The AES-192 and AES-256 fallback builds each reported
`direct_unsupported=1` and `public_ecb=1`. These tests establish the adapter's
cryptographic behavior and this isolated workload on the tested firmware.
They do not measure an NFC exchange or firmware crypto-mutex contention.

To test software CMAC with AES1 for its individual AES blocks, omit
`TC_AES_HARDWARE_CBC_MAC=ON` while keeping `TC_AES_HARDWARE_BLOCK=ON`. CBC can
independently select its whole-buffer hook. The same known-answer and bulk
outputs must match the table above.

## AES-128 only, software CMAC

The minimal build includes only AES-128 ECB and CMAC, with the AES1 block hook.
Its CMAC framing, padding and chaining run in software; the AES block primitive
inside CMAC uses AES1. The CBC and CBC-MAC batch hooks, DES and SHA-256 are
disabled. Stage the library as above and copy `minimal_application.fam` to
`application.fam`, plus `tc_aes_minimal.c`, into the app root. Then select:

```sh
python3 tools/select_sources.py --preset aes128-cmac \
  --define TC_AES_ENABLE_ECB_ENCRYPT=ON \
  --define TC_AES_SBOX_MODE=fast \
  --define TC_AES_HARDWARE_BLOCK=ON --output-dir "$APP_DIR"
```

Run `ufbt -c`, `ufbt lint`, and `ufbt launch`. On the tested Flipper, the
manifest contained only `common.c`, `aes.c`, `aes_modes.c`, `aes_cmac.c`,
`aes_mac.c` and `mac_core.c`, plus the AES1 adapter. The app reported
`key_bits=128`, `hardware_block=1`, `software_cmac=1`, and
`direct=1`, `ecb=1`, `cmac=1` in
`/ext/apps_data/tc_aes_minimal/result.txt`.

## Hardware RNG and software DRBG

The Flipper random adapter uses the STM32WB55 hardware RNG through
`furi_hal_random_fill_buf`. The library's HMAC_DRBG then obtains entropy from
that adapter, while its instantiate, generate and reseed logic runs in software.
Stage the library in a separate app directory, copy `random_application.fam`
to `application.fam`, and copy `tc_random_probe.c` beside it. Select:

```sh
python3 tools/select_sources.py --preset sha256-hmac \
  --define TC_ENABLE_DRBG=ON \
  --define TC_DRBG_ENABLE_HMAC=ON \
  --define TC_DRBG_HMAC_SHA256=ON --output-dir "$APP_DIR"
```

Run `ufbt -c`, `ufbt lint`, and `ufbt launch`. Read
`/ext/apps_data/tc_random_probe/result.txt` with `storage read`. The probe
checks two hardware fills, the 48-byte instantiate request, two distinct DRBG
outputs, the 32-byte reseed request and the `TC_DRBG_random_source` callback.
The five Boolean result fields must equal `1`, and `entropy_calls` must equal
`2`. This is a functional check, not a statistical entropy assessment. The
Flipper HAL random function has no error status to propagate to the adapter.

On firmware 1.5.1 (`9e810dc3`, built 2026-10-15), the device reported
`hardware_rng=1`, `instantiate=1`, `generate=1`, `reseed=1`,
`drbg_source=1`, and `entropy_calls=2`.
