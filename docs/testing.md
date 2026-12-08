<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Running the tests

Run the host tests from a checkout. CMake builds the enabled munit and doctest tests, examples,
and configuration checks. The test fixtures are already in the source tree.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure --label-exclude '^extended$'
```

Use `ctest --test-dir build --show-only` to list the configured tests. Build the executable before
selecting its test with `ctest -R`. After a fix, use `--rerun-failed --output-on-failure` to rerun
the failures.

## Make targets

Slow vector, oracle and packaging tests carry the `extended` CTest label. Run the native and
Rust suites from a checkout before a release:

```sh
make test-full
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked --workspace --all-features -- --include-ignored
```

The `test_single_features_*` tests divide the selector matrix into eight independently rerunnable
shards. CTest allows 10 minutes per shard and 20 minutes for `test_wycheproof_primality_small`,
which runs a Python primality oracle and the byte-limb RSA reader. The full native GitHub Actions
workflow also limits the job as a whole.

Run the Rust selector tests for operations enabled through an application manifest. The format
runner exercises the public Rust APIs and checks the native archive exports. It supplies the
paths to the checked-in vectors.

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_format_selectors.py
```

Use `--family x509_path` to run only the X.509 path profiles. Run with `--help` for the full
list of families.

The AES runner checks known answers and native archive symbols across all three key widths.
It covers operation selectors, their shortcuts, and mixed-width builds. Use `--width` to
limit the single-width cases, `--operation` to select a fixed-width operation, or `--dynamic`
to check the runtime-width API on its own. The mixed-width profiles also run unless you pass
`--operation`.

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_aes_archive.py
```

The package check builds the two crate archives from a checkout and compiles them offline
from the packaged sources. Run `cargo +stable fetch --locked` once if the dependency cache
is empty.

```sh
RUSTUP_TOOLCHAIN=stable python3 tests/rust/check_packages.py
```

GitHub runs the pre-release checks when you select `pre_release` under **Actions → CI → Run
workflow**, or push a tag that matches `v*`. See the [CI checks](verification.md#ci-verification)
for the full matrix.

| Target                                  | Runs                                                                         |
| --------------------------------------- | ---------------------------------------------------------------------------- |
| `make test`                             | `build`, skipping `extended` tests                                           |
| `make test-full`                        | `build-full` with `TINY_CRYPTO_TEST_FULL=ON` and every test                  |
| `make test-sanitize`                    | `build-sanitize` with ASan, UBSan and null-guard checks, skipping `extended` |
| `make test-sanitize-full`               | the sanitizer build with every test                                          |
| `make test-msan`, `make test-msan-full` | MemorySanitizer, which needs Clang on Linux                                  |
| `make test-cpp`                         | the C++ tests                                                                |
| `make test-compilers`                   | `make test` once per installed compiler pair in `TOOLCHAINS`                 |

The sanitizer targets set `TINY_CRYPTO_SANITIZE` and cover memory safety and undefined behavior.
MemorySanitizer uses a dedicated Clang build because every linked object must be instrumented.

The secret-flow tests mark EC scalars and RSA private key material as
uninitialized in MemorySanitizer. They check for branches and memory
addresses driven by those values. EC tests run at `-O1`, `-O2`, `-O3`, and
`-Os`. The harness permits the existing input-validity, signing-retry,
and computation-fault verdicts. ECDSA charges the work budget for every
nonce attempt, so the caller can observe how many attempts were used.

## Profiles and feature configurations

`TINY_CRYPTO_RESOURCE_PROFILE` is empty for the default build, or `micro`, `mini` or `desktop`.
Individual `TINY_CRYPTO_*` options override the profile defaults.

```sh
cmake -S . -B build-full -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=ON \
  -DTINY_CRYPTO_RESOURCE_PROFILE=desktop
cmake --build build-full --config Release --parallel
ctest --test-dir build-full -C Release --output-on-failure
```

Configuration tests compile minimal, maximal and invalid combinations and check that the installed
headers describe the library's feature set. `test_application_targets` configures, builds and runs
every [application target](targets.md) under each resource profile. RSA tests exercise each
modulus-size gate on its own. C++ header tests compile with features both on and off, so a wrapper
can only expose C operations that exist.

## Test options

The default host suite uses checked-in corpora. Options select alternate corpus locations and
enable extra checks such as external oracles, fuzzing, and card hardware. Run
`cmake -LAH -N build` after configuring to see the effective settings.

External corpus locations: `TINY_CRYPTO_TEST_ECDSA_DSS_DIR`, `TINY_CRYPTO_TEST_RSA_DSS_DIR`,
`TINY_CRYPTO_TEST_EC_CAVP_DIR`, `TINY_CRYPTO_TEST_WYCHEPROOF_DIR`,
`TINY_CRYPTO_TEST_SM_CAPTURE_DIR`, `TINY_CRYPTO_TEST_TLV_CORPUS`,
`TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE` and `TINY_CRYPTO_TEST_UNICODE_DIR`.

Oracles and integration jobs: `TINY_CRYPTO_TEST_EC_ORACLE`, `TINY_CRYPTO_TEST_OPENSSL`,
`TINY_CRYPTO_TEST_ESP_ECDSA`, `TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE`, `TINY_CRYPTO_TEST_PIV_CARD` and
`TINY_CRYPTO_TEST_FULL`.

## Vendored vectors

Checked-in known answers cover crypto regressions without OpenSSL. CAVP, ACVP and Wycheproof
adapters broaden algorithm coverage, and OpenSSL and Python `cryptography` jobs act as independent
oracles.

The CAVP, ACVP, Wycheproof, PIV, TWIC, X.509, Unicode, TLV and EAC vectors live under
`tests/vectors/`, and the tests download nothing.
[`tests/vectors/README.md`](../tests/vectors/README.md) lists the collections, and
[test vectors and CI verification](verification.md) documents each corpus, its upstream
specification and every CI job. Point a test at another copy of a corpus with the directory options
in [Test options](#test-options).

Each corpus root has a provenance README and a recursive `SHA256SUMS`. `test_vector_manifests`
requires every vector file to appear in a manifest. It rejects missing files, unlisted files,
entries outside their directory and digest changes. The Wycheproof subset keeps only the documents
the adapters exercise, and the runner reports the parameter groups it skips.

### X.509 path corpora

`test_x509_path_corpus` runs `tests/x509/path_corpus.py` over every case of the vendored
x509-limbo files, NIST PKITS `ValidCertificatePathTest1` and the synthetic `path_violations`
scenarios. `tests/x509/path_corpus_review.py` holds one reviewed classification per case:

- A case without an entry runs with the upstream verdict. FAILURE expects
  `TC_X509_PATH_INVALID` unless `LIMBO_FAILURE_STATUS` records `TC_X509_PATH_UNSUPPORTED` or
  `TC_X509_PATH_LIMIT`.
- `LIMBO_DEVIATIONS` records each deliberate disagreement with its RFC citation, such as RFC 5280
  rules for conforming CAs that the section 6.1 algorithm does not check.
- `LIMBO_SKIPS` names cases outside path validation: server name matching and CA/Browser Forum
  profile rules.
- `SYNTHETIC_CASES` pins each OpenSSL verdict from the synthetic manifest beside the library
  status.

The runner pins the corpus digests. A changed corpus or upstream verdict, a table entry for an
unknown case, or an unreviewed synthetic scenario fails the test. x509-limbo `max_chain_depth`,
`extended_key_usage` and `key_usage` map onto `max_certificates`, `purpose` and `key_usage`.

## AVR builds and budgets

AVR checks compile the public headers and selected operations with the AVR toolchain, then enforce
the configured flash, RAM, stack and work ceilings. The `*_compile_avr` tests run when CMake finds
`avr-gcc`. With `qemu-system-avr` also on the path, the `*_qemu_avr` tests run AES, AES key wrap
and a scripted PIV read on an emulated ATmega328P through `tests/avr/run_qemu.py`.

Run `tools/measure_avr_resources.py --check tests/budgets/avr.json` to check linked flash, static
RAM, and project stack. The tool requires the recorded major version, avr-gcc 16, by default.
Use `--allow-compiler-mismatch` to run another major version. On macOS, install the compiler and
binutils with `brew install osx-cross/avr/avr-gcc@16`. The tool finds that Homebrew keg.
Set `AVR_CC` to name another compiler.

Use `--write-budgets tests/budgets/avr.json` to record fresh ceilings and review the diff. The
benchmark report looks for the Pico SDK at `build-tools/pico-sdk` and the Arm compiler in the
PlatformIO `toolchain-gccarmnoneeabi` package. Set `PICO_SDK_PATH` or `PICO_TOOLCHAIN_PATH` to
override those locations.

## ESP-IDF signed image tests

The ESP-IDF tests verify checked-in signed-image fixtures and policy behavior on the host.

## Reproducing CI sanitizer jobs

The CI workflow is the source of truth for compiler flags. Reproduce it locally with `act` and the
checked-in sanitizer workflow:

```sh
act workflow_dispatch --bind -W .github/act/cms-sanitizer.yml -j gcc
act workflow_dispatch --bind -W .github/act/cms-sanitizer.yml -j clang
act workflow_dispatch --bind -W .github/act/cms-sanitizer.yml -j msan
```

Run one sanitizer configuration at a time when builds share a directory. Save the full failing
command and seed before reducing a failure.

## Null-guard instrumentation

`TINY_CRYPTO_TEST_NULL_GUARD=ON`, set by `make test-sanitize`, checks every public C function for
missing argument checks. The build generates `null_guard_wrappers.h` from Clang's AST of the public
headers and force-includes it into the C test sources. Generating the wrappers needs Clang, even in
GCC builds. C++ tests call the library directly.

Before each public call a test makes, the wrapper repeats the call once per pointer argument with
that argument NULL, and once per span argument with NULL data and the caller's nonzero length. The
other arguments keep the test's real values, so the call gets past the library's argument checks.
AddressSanitizer or UndefinedBehaviorSanitizer then reports any unguarded dereference. A NULL call
that returns `TC_RESULT_OK` aborts the test with the function and parameter name.

- A pointer followed by an integer count becomes NULL only when the count is nonzero.
- `void*` callback contexts named `context` or `user` pass through unchanged.
- [`tests/null_guard/nullable.txt`](../tests/null_guard/nullable.txt) lists parameters that accept
  NULL by contract, each with its reason. Add an entry only when the public header documents the
  NULL behavior.
- Writable objects passed by pointer are restored after each repeated call. Span contents stay
  as they are, because an argument error must leave outputs unchanged.
- The wrappers include `<stdint.h>`, which fixes the C library's feature-test macros. A source that
  defines one, such as `_POSIX_C_SOURCE`, before its first include gets the same definition on the
  command line. A source that defines one macro with two values compiles without the wrappers.
- `tc_skip_null_guard` keeps one test executable on direct calls when the repeated calls would
  change library state the test counts, such as a fault injection counter.

`test_null_guard_coverage` runs after the other tests. It lists unreached cases that are missing
from [`tests/null_guard/uncovered.txt`](../tests/null_guard/uncovered.txt). Cover each new public
function with a C test, which also brings it under the instrumentation.

## Fuzzing

Configure the Clang fuzz build, build the targets, then run their regression tests:

```sh
cmake -S . -B build-fuzz \
  -DTINY_CRYPTO_BUILD_TESTS=ON \
  -DTINY_CRYPTO_BUILD_FUZZERS=ON \
  -DCMAKE_C_COMPILER=clang
cmake --build build-fuzz \
  --target fuzz_tlv fuzz_pki fuzz_ocsp fuzz_piv_apdu fuzz_gzip fuzz_twic
ctest --test-dir build-fuzz -R '^test_fuzz_' --output-on-failure
```

Keep minimized seeds that reach distinct parser states. New corpus files need the same provenance
and manifest checks as other vectors.

## Arduino, PlatformIO and installed packages

Package checks compile the `.ino` sketches, pack the PlatformIO library for inspection and build
CMake consumers from an installation. The archives must contain the public sources, licenses and
supported examples, and exclude external corpora. Size limits catch accidental repository-wide
exports. `library.properties` supports direct Arduino source imports and build testing.

## PIV test fixtures

The secure messaging link tests run against the card model in `tests/support/sm_card.c`, covering
every session-loss case. `test_sm_primitives_corpus` replays the recorded NIST SD 33 exchanges of
`tests/vectors/piv/sm_captures` byte for byte through the link, `test_piv_sm_synthetic` replays
generated sessions, and `fuzz_piv_apdu` checks the session-loss rule on raw and authenticated
answers.

### SD 33 test cards

The SD 33 root is unavailable, so the tests pin the issuing CAs of `tests/vectors/x509/ocsp/sd33`.
Card 2 has its card certificates and CHUID signer under the RSA 3072 CA and its secure messaging
signer under the ECC P-384 CA. Card 4 has all of them under the ECC P-256 CA. A pinned issuing CA
signs its own CRLs, and the revocation engine accepts it as CRL signer with an empty path when its
certificate is current and permits cRLSign (RFC 5280 section 6.3.3 (f),
[revocation](x509-revocation.md)). The vendored CRLs in
`tests/vectors/x509/crl/sd33` expire on 2026-10-01 and the OCSP responses on 2026-09-30, so the
tests evaluate at 2026-09-29T18:00:00Z. Supply current evidence for live validation.

## Hardware tests

Hardware tests are opt-in and carry the `hardware` CTest label. Configure
`TINY_CRYPTO_TEST_PIV_CARD=ON`, build the named targets, connect the intended reader and card, then
run only that label:

```sh
cmake -S . -B build-card -DTINY_CRYPTO_TEST_PIV_CARD=ON
cmake --build build-card --target test_piv_card_hardware test_piv_inspect_live
ctest --test-dir build-card -L hardware --output-on-failure
```

These tests may change card authentication state or consume retry counters. Read the target's help
and fixture requirements first. Simulator, host and link results count separately from runs on a
physical card.

### PIV card hardware tests

The tests exit with status 77 (skipped) until `TC_PIV_CARD_READER` names a substring of exactly one
reader. [`tests/piv/hardware/card_config.h`](../tests/piv/hardware/card_config.h) lists the
variables for the PIN, pairing code, retry floor, expected card, trust, revocation and evaluation
time.

## Regenerating vectors

Vector and table generators live under `tools/` and share the CAVP parser and C-array emitter.
`make regenerate-vectors` runs the hash, DES and KDF generators. Regeneration must be
deterministic: run it twice and require a clean `git diff` after the second run. Generator
dependencies are development requirements and stay out of shipped packages.

[Benchmarks](benchmarks.md) covers flash, RAM and stack measurements per board.
