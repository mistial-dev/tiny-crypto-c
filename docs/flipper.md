<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-FileCopyrightText: The CORE Group -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Flipper Zero

Build for F7 with [uFBT](https://github.com/flipperdevices/flipperzero-ufbt).
The full checkout's `.github/workflows/flipper.yml` runs APPCHK on the release and
development SDK channels. See the
[preset resource measurements](flipper-resources.md) for flash and stack use.

## Build a probe

The SDK check builds one sample application, `tc_probe`, once for each preset.
Each build links the selected sources and passes the SDK application check.
The host runs the known-answer tests for the same presets.

Start in an empty app directory outside the library checkout. Choose one source:

- For a local build, set `CRYPTO_ROOT` to the absolute path of a Git checkout or
  extracted source archive and run the staging command below.
- With a staged slim package, place its root at `lib/tiny-crypto-c` and go directly to
  [preset selection](#select-a-preset).
- For a published slim tag, use the [submodule instructions](#pin-a-slim-release).

### Stage a local package

```sh
mkdir -p lib
python3 "$CRYPTO_ROOT/tools/stage_embedded_package.py" --flipper lib/tiny-crypto-c
```

### Pin a slim release

For a distributed app, pin the slim release as a submodule at the same path.
The `flipper` branch has its own root commit and contains only the staged
package. Match the library tag `vX.Y.Z` to the slim tag `flipper-vX.Y.Z`.
Set `SLIM_TAG` to the published slim tag. The catalog bundles
non-hidden submodule files recursively, including any tests in full checkouts.
uFBT lint skips libraries under `lib/` and scans `vendor/`.

```sh
git submodule add -b flipper https://github.com/mistial-dev/tiny-crypto-c.git lib/tiny-crypto-c
git -C lib/tiny-crypto-c checkout --detach "$SLIM_TAG"
git add .gitmodules lib/tiny-crypto-c
```

### Select a preset

Copy the template and one matching configuration.
Choose the preset for the operation the app needs. Keep the package's `src` directory
intact. Each preset includes two shared headers named by their content digest.
They provide the defaults and checks common to every preset. The standalone
selector emits self-contained configuration headers.

| Operation              | Presets                                                          |
| ---------------------- | ---------------------------------------------------------------- |
| Common helpers         | `none`                                                           |
| Hash and HMAC          | `sha256-hmac`, `sha512-hmac`, `sha1-hmac`                        |
| BLAKE2b and BLAKE2s    | `blake2`                                                         |
| Key derivation         | `pbkdf2-sha512`, `hkdf-sha256`                                   |
| Stream ciphers         | `chacha20`, `salsa20`                                            |
| Block ciphers and CMAC | `aes128-cbc`, `aes128-ecb`, `aes128-cmac`, `3des-cbc`, `desfire` |
| Signature verification | `p256-verify`                                                    |

Reserve SHA-1, 3DES and ECB for existing protocols that require them.
The PBKDF2 probe uses two iterations to exercise the test vector. Choose the
application's work factor separately and bound the iteration count before calling.

The Flipper `desfire` preset selects the primitives dfc-core calls directly.
It includes AES-128 CBC, DES and TDEA ECB, CBC and inverse CBC, AN10922 key
diversification, and CRC-16 and CRC-32. The CMake `desfire` target also enables
standalone AES ECB and AES/DES CMAC.

### AES1 adapter

The AES1 adapter is opt-in. It uses `furi_hal_crypto_load_key` and
`furi_hal_crypto_unload_key` to hold the firmware's crypto mutex while it
reconfigures AES1 for a raw AES-128 key. **Consumers keep the firmware's NFC
listener and receive callback.** The inspected F7 firmware at commit
`e459e2d939db7f292d7dcfe6935b8fb2641409e3` calls that callback from its
NFC worker thread, where waiting for the crypto mutex is allowed.
The app does not need its own NFC driver to use AES1.

To enable AES1 in an app:

1. Select the AES block hook when generating the preset. Build the app and
   library from the same generated headers and manifest.

   ```sh
   python3 "$CRYPTO_ROOT/tools/select_sources.py" --preset desfire \
     --define TC_AES_HARDWARE_BLOCK=ON \
     --define TC_AES_HARDWARE_CBC_ENCRYPT=ON \
     --define TC_AES_HARDWARE_CBC_MAC=ON --output-dir .
   ```

1. In the app's `application.fam`, pass `aes1=True` to the helper. The
   unmodified template calls `tiny_crypto(app_root)` and leaves AES1 off.

   ```python
   tc_defines, tc_library = tc["tiny_crypto"](app_root, aes1=True)
   ```

1. Keep `cdefines=tc_defines` and `fap_private_libs=[tc_library]` on every
   `App` that links this library, including plugins. This links the AES1 source
   and gives the app and library the same configuration. Regenerate the
   manifest and headers together after changing the preset. A build with
   a hardware hook enabled but no adapter source has an unresolved HAL symbol.

Keep `nfc_start` and the app's current callback registration. Call the normal
tiny-crypto-c AES, CBC and CMAC APIs inside that callback. The library dispatches
to AES1 when the adapter can handle the operation. The app still owns NFC
framing, DESFire session state, IV selection, padding and response deadlines.
Do not call the adapter from an ISR, a callback that cannot wait for a mutex,
or while the same thread holds a `furi_hal_crypto` key session. If the app
replaces the firmware NFC worker with an ISR-based path, keep AES1 off there
or move the crypto work to a task that can wait. The adapter never manages NFC.

This integration depends on the firmware implementation of those two exported
functions retaining the AES1 mutex across the pair. Check that implementation
against the firmware version used on the device as well as the SDK used for APPCHK: `load_key` must acquire the crypto mutex and enable AES1, and
`unload_key` must disable AES1 and release that mutex on the same thread. If
this is unverified for a firmware version, leave `aes1=False` and regenerate
the preset without the AES1 hardware switches. The adapter uses a complete,
aligned dummy key for `load_key`, then writes the real AES-128 key directly to
AES1. It clears the key and IV registers before `unload_key`. When `load_key`
fails, for example on a busy mutex, the hook returns `TC_RESULT_UNSUPPORTED`
and the library runs that operation in software. It supports
single-block encryption, whole-buffer CBC encryption and CBC-MAC blocks for
CMAC. AES-192/256 falls back to software when enabled. Other modes use the
block hook or software fallback according to the caller's mode.
Select the three AES1 switches independently. A build with only
`TC_AES_HARDWARE_BLOCK=ON` uses the library's CBC and CMAC code with AES1 for
individual AES blocks. It does not require the whole-buffer or CBC-MAC hooks.
`load_key` waits indefinitely for the firmware mutex, so measure contention
and the entire NFC response on the device before relying on a response deadline.
Do not call `furi_hal_bus_disable(FuriHalBusAES1)` to acquire AES1: it does not
hold the firmware crypto mutex and can reset another user's operation.

Before shipping, run AES-128 ECB, CBC and CMAC known-answer tests on the device,
then test a chained NFC exchange under crypto mutex contention. APPCHK verifies
only symbol imports. The firmware HAL's `load_key` sets AES-256 and reads 32 key
bytes, so it cannot load a raw AES-128 key. The adapter supplies its own full-size dummy
buffer, then sets AES1 to AES-128 after taking the mutex. Do not pass a 16-byte
DESFire key directly to `furi_hal_crypto_load_key`.

The [AES1 device probes](../ports/flipper/hardware_probe/README.md) provide
repeatable known-answer, software fallback and 261-block timing checks. Their
measured crypto path does not include NFC framing or mutex contention.

For D40 chaining, the reader uses `TC_DES_CBC_encrypt_inverse` on send and
`TC_DES_CBC_decrypt` on receive. The card uses `TC_DES_CBC_encrypt` on send and
`TC_DES_CBC_decrypt_inverse` on receive. Each call transforms whole blocks in
place. The caller selects the IV and handles session state, framing, padding,
and checksums. The native DES tests replay cryptograms from the `dfc-core`
EV3 handshake capture.

Firmware that only uses D40 can select two-key storage. Generate the `desfire`
configuration with one override, and use it for the library and the application.

```sh
python3 "$CRYPTO_ROOT/tools/select_sources.py" --preset desfire \
  --define TC_DES_CONTEXT_MAX_KEYS=d40 --output-dir .
```

The `d40` setting accepts 8-byte and 16-byte keys. The stock preset keeps
three-key support. The `tc_probe` sample loads a 24-byte key, so it reports failure
under `d40`.

Proxmark3 `tdes_nxp_send` and `tdes_nxp_receive` run standard TDEA CBC. Their
replacements are `TC_DES_CBC_encrypt` and `TC_DES_CBC_decrypt`, with
`TC_DES_set_iv` to load the IV. The tiny-crypto functions work in place and keep
the chaining value in the context.

#### DES context size

Sizes of `sizeof(struct TC_DES_ctx)` in bytes with CBC selected and CTR off,
measured with `arm-none-eabi-gcc` (Cortex-M4) and `avr-gcc` (ATmega328P) at `-Os`.
The two targets agree except for one byte of padding in `fast` mode.

| S-box mode    | `full`         | `d40`          | `single`       |
| ------------- | -------------- | -------------- | -------------- |
| constant-time | 299            | 203            | 107            |
| fast          | 396 (AVR: 395) | 268 (AVR: 267) | 140 (AVR: 139) |

Four static contexts take 1196, 812 and 428 bytes in constant-time mode, so `d40`
saves 384 bytes (512 in `fast` mode). CTR mode adds 10 bytes to each constant-time
context. In constant-time mode the `d40` setting adds 14 bytes of flash on
Cortex-M4 and 46 bytes on AVR to `des.c` and `des_modes.c`. The largest stack
frame in those files is the same for all three settings. Turning
`TC_DES_ENABLE_TDES` off gives the `single` sizes.

```sh
port=lib/tiny-crypto-c/ports/flipper
cp "$port"/template/* .
preset="$port/presets/sha256-hmac"
cp "$preset"/manifest.json "$preset"/tc_user_config*.h .
ufbt -c
ufbt lint
ufbt
```

Expect `APPCHK` for `dist/tc_probe.fap`. This checks imports against firmware
exports. Running the app exercises the HAL random source and the preset probe.
The entry point returns zero on success and one on failure.

### Generate a standalone configuration

As an alternative to copying a preset, a full Git checkout can generate the configuration
directly in the app root. Keep the template and library in the same locations as above.

```sh
python3 "$CRYPTO_ROOT/tools/select_sources.py" --preset sha256-hmac --output-dir .
```

Keep the selector and library at the same revision. Commit the generated
headers and `manifest.json` together. Preserve Flipper formatting on root
headers for `ufbt lint`. Clean after replacing generated files because SCons
can cache objects across changes to headers included through macros.

## Application manifest

Copy [application.fam](../ports/flipper/template/application.fam) into the
app root. The helper resolves files relative to the manifest, including when
the catalog loads the app from another directory. Use trusted, pinned sources
because the build evaluates Python.

The helper checks the generated manifest against the SHA-256 digest in
`tc_user_config.h`. Copy the manifest and both headers together whenever
the selection changes. The helper constructs `Lib(sources=...)` with an explicit list, avoiding
recursive discovery of examples and tests. Its `cincludes=["."]` makes the
app root visible when compiling private library sources. Put all `TC_*`
defines on `App`. They propagate to private libraries. Defines placed on
`Lib` apply only to that library.

Use the same `cdefines=tc_defines` and `fap_private_libs=[tc_library]` on
each plugin `App` that uses the library. `TC_USER_CONFIG` selects the header.
`TC_EXPECTED_CONFIG_FINGERPRINT` pins that selection at compile time.
The F7 helper sets `TC_EXPECTED_RESULT_BYTES=1` for the SDK's short-enum ABI.
Use the same enum flags for the app, its private library and each plugin.
A translation unit compiled with `-fno-short-enums` fails the width check in
`<tiny_crypto/common.h>`.

For a separately built `.fal`, expose the compiled `TC_CONFIG_FINGERPRINT`
as a `uint64_t` in a fixed plugin descriptor. Compare it to the host value
before passing any context or workspace. Reject a mismatch. Pin the same
library revision and plugin API version on both sides. The configuration
fingerprint checks configuration agreement only. For example, after the
plugin manager verifies the app ID and API version, check the first field
of the application-defined interface.

```c
typedef struct {
    uint64_t config_fingerprint;
    TC_status (*run)(void);
} PluginApi;

static inline TC_status run_plugin(const PluginApi* plugin) {
    if(!plugin || plugin->config_fingerprint != TC_CONFIG_FINGERPRINT || !plugin->run) {
        return TC_ERROR;
    }
    return plugin->run();
}
```

Initialize the plugin's first field with `TC_CONFIG_FINGERPRINT` in its own
translation unit.

## Random source

Include `<tc_flipper_random.h>` and use
`TC_random_source random = tc_flipper_random_source();`. The adapter calls
`furi_hal_random_fill_buf` synchronously. The HAL has a void return type.
A zero-length request succeeds without a HAL call. A nonempty request needs
a writable buffer. The template clears its sample after use.

For a software DRBG backed by the Flipper hardware RNG, select the
`sha256-hmac` preset with `TC_ENABLE_DRBG=ON`, `TC_DRBG_ENABLE_HMAC=ON`, and
`TC_DRBG_HMAC_SHA256=ON`. Pass `tc_flipper_random_source()` to
`TC_DRBG_instantiate`, then use `TC_DRBG_generate` or
`TC_DRBG_random_source`. Keep the DRBG context until all consumers finish and
call `TC_DRBG_uninstantiate` to clear it. The [device probe](../ports/flipper/hardware_probe/README.md#hardware-rng-and-software-drbg)
checks instantiate, generate and reseed with the hardware source.
The Flipper HAL random call reports no status, so the adapter cannot report
peripheral health or timeout failures through `TC_random_source`.

## Stack budget

The SDK defaults to 2,048 bytes per app thread. The probe requests 4,096
bytes to accommodate a local verification workspace. Set the production
thread's budget from its own deepest call chain.

For example, with the release SDK above and Arm GCC 12.3.1 at `-Os`,
`p256-verify` uses 24 bytes in `tc_probe_app`, 1,160 bytes in `tc_probe`
and 144 bytes in `TC_ECDSA_verify_digest`. Those three frames total 1,328
bytes before the elliptic-curve arithmetic calls.

1. Add `cflags=["-fstack-usage"]` to the helper's `Lib` in a measurement
   copy. Run `ufbt -c` and `ufbt`. Inspect the resulting `.su` files in
   the SDK build directory. For app and callback frames, repeat their
   commands from `.vscode/compile_commands.json` with the same flag.
1. Add the bytes for simultaneously active frames, including caller locals,
   crypto helpers, callback paths and firmware calls. Count reused scratch
   once. A single frame measurement excludes callees. Review dynamic frames
   separately and reserve headroom for platform overhead.
1. Move large workspaces into caller-owned app storage when needed. Give
   overlapping operations separate storage. Measure the thread's minimum
   free stack during the deepest success and error paths on hardware.

## Release pins

The CI release gate requires APPCHK and resource checks on both SDK channels.
Download the `flipper-sources-<commit>` artifact from the successful run.
Extract it and run `sha256sum --check SHA256SUMS` alongside the
`tiny-crypto-c` directory. The checksums cover the source package exercised
by the release SDK.

Stage the package from the signed `vMAJOR.MINOR.PATCH` source tag. Use the orphan
`flipper` branch in the same repository. Keep its history linear by committing
each complete package on top of the previous slim release. Verify the complete
file list and contents against the staged package, including removals. Sign the
package commit and the matching `flipper-vMAJOR.MINOR.PATCH` tag. Record the
source and package commit IDs in the release notes.
Publish the tested SDK and API versions, configuration default changes
and measured resource costs with each release. Check the library tag
and the submodule commit together before updating a catalog entry.

## Catalog submission

Use the [catalog manifest format](https://github.com/flipperdevices/flipper-application-catalog/blob/main/documentation/Manifest.md) and [contribution guide](https://github.com/flipperdevices/flipper-application-catalog/blob/main/documentation/Contributing.md).
In the catalog checkout, create `applications/<category>/<appid>/manifest.yml`.
Replace the sample URL and SHA with the public app repository and its full
40-character commit ID from `git rev-parse HEAD`.

```yaml
sourcecode:
  type: git
  location:
    origin: https://github.com/OWNER/APP.git
    commit_sha: "0123456789abcdef0123456789abcdef01234567"
short_description: Verify a message on Flipper Zero.
description: "@README.md"
changelog: "@CHANGELOG.md"
screenshots:
  - screenshots/main.png
```

- Match the category and app ID in `application.fam`. Increase `fap_version`
  for every update. Use a unique app ID and an app-specific entry point.
- Use level 1 and 2 headings, bold, italic, lists and links in catalog text.
  Supply at least one original qFlipper screenshot. Remove debug logging.
- Distribute the linked app under GPL-compatible terms, retain license
  notices and provide corresponding source under the applicable GPL terms.
  tiny-crypto-c uses GPL-2.0-or-later.
- Run the bundler from the catalog checkout after replacing the path
  placeholders.

```sh
python3 tools/bundle.py applications/<category>/<appid>/manifest.yml bundle.zip
```

## Blowfish and LRP cost

Both are off in every preset. Enable them in a custom selection. Object sizes are
for `blowfish.c` and `lrp.c` alone at `-Os` before linking. LRP also needs the
AES and CMAC code.

| Item                            | Cortex-M4  | AVR (ATmega2560) |
| ------------------------------- | ---------- | ---------------- |
| `blowfish.c` flash              | 4860 bytes | 5828 bytes       |
| `struct TC_Blowfish_ctx`        | 4172 bytes | 4169 bytes       |
| Largest Blowfish stack frame    | 48 bytes   | 33 bytes         |
| `lrp.c` flash                   | 1126 bytes | 2194 bytes       |
| `struct TC_LRP_ctx`             | 273 bytes  | 273 bytes        |
| Largest LRP frame (`aes_block`) | 200 bytes  | 187 bytes        |

The Blowfish flash figure includes its 4168-byte constant table. Put the context
in static or heap storage. It is larger than the 4096-byte stack of the sample
application.
