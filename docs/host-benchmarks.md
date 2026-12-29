<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Compare host benchmarks

Use the same compiler, flags, feature set and fixtures for both builds. Keep the
CMake caches and compile commands with the results. Run on an idle host. Python 3
generates the PKI fixtures. The library does not link the benchmark programs.

```sh
cmake -S . -B build-perf -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_BENCHMARKS=ON -DTINY_CRYPTO_RESOURCE_PROFILE=desktop \
  -DTINY_CRYPTO_ENABLE_PBKDF2=ON -DTINY_CRYPTO_ENABLE_BLAKE2=ON
cmake --build build-perf --target benchmark_pki benchmark_crl benchmark_aes benchmark_hash benchmark_kdf
build-perf/benchmark_pki
build-perf/benchmark_crl
```

Build the other revision in a separate directory. With the two build directories
named `before` and `after`, compare the same cases on each revision.

```sh
python3 tools/benchmark_pairs.py before/benchmark_pki after/benchmark_pki > pki.json
python3 tools/benchmark_pairs.py --samples 7 before/benchmark_hash after/benchmark_hash --boundaries > hash.json
```

Each case runs once before timing. The tool alternates which binary runs first
across seven pairs by default. It rejects different profile lines or case lists.
The profile records selected settings only. Check the remaining flags separately.

The JSON includes operations per second for each run. A positive
`median_change_pct` means higher throughput. `mad_pct` is the median absolute
deviation of the paired changes in percentage points. Repeat noisy comparisons.
For other workloads see [hashes and key derivation](hash-benchmarks.md) and
[embedded measurements](benchmarking.md).

## Interpret the PKI cases

- Source hashing reads 4,097 bytes through three window sizes and two step
  limits. Each case checks the read budget and compares with a one-shot digest.
- X.509 search tries 16 unrelated or same-name candidates. A test callback
  rejects every signature. The cases require zero and 16 checks respectively.
  They isolate search and parsing costs. Real verification adds signature work.
- CMS compares primitive and fragmented content, then two signers over 4 KiB
  of attached or detached content. Reuse requires identical immutable content
  and the same digest algorithm. Each signer still has its own attribute checks.
  These synthetic cases measure content binding and omit signature and trust checks.
- CRL cases cover 8 and 96 entries with first, last and absent serials. Compare
  scanning an indexed record with preparing a match and looking it up repeatedly.
  For a fixed query, divide preparation time by the time saved per lookup and
  round up to estimate the break-even count. Use seconds per operation and
  include cleanup. The comparison excludes issuer, freshness and trust checks.
