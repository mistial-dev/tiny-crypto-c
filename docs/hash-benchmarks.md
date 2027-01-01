<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Measure hashes and key derivation

Run these commands from a source checkout with a single-configuration CMake generator.
The desktop profile enables the SHA families, HMAC, HKDF and DRBG. Enable BLAKE2 and
PBKDF2 explicitly in the benchmark build.

```sh
cmake -S . -B build-hash -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=ON \
  -DTINY_CRYPTO_RESOURCE_PROFILE=desktop \
  -DTINY_CRYPTO_ENABLE_BLAKE2=ON -DTINY_CRYPTO_ENABLE_PBKDF2=ON
cmake --build build-hash --target benchmark_hash benchmark_kdf
build-hash/benchmark_hash
build-hash/benchmark_hash --boundaries
build-hash/benchmark_kdf
build-hash/benchmark_kdf --hmac-derivations
```

## Hash workloads

The ordinary run measures setup with cleanup and complete one-shot operations on
32-byte and 16 KiB messages. The boundary run starts messages one byte past an
aligned address. It covers empty input, one byte, lengths immediately around each
block or sponge rate, 1 KiB and 16 KiB. SHA-1, SHA-2 and MD5 also cover the lengths
where padding first needs another block.

Compare the fixed SHA digest with the generic multipart operation and a stream
updated one block at a time. The multipart input has two halves separated by an
empty span. A separate 1 KiB stream uses single-byte updates. When a one-shot
digest is enabled, the block-sized stream and multipart cases compare their
outputs with that digest before timing. HMAC uses keys one byte below, at and one
byte above the block size.

BLAKE2s and BLAKE2b use unkeyed streams with full-length output. KMAC256 uses a
32-byte key and tag. When both KMAC operations are available, the stream checks
its tag against the one-shot call. SHA-3 and SHAKE measure the internal sponge
when another feature enables Keccak. The SHAKE comparison reads one full rate
plus one byte in one call and then in two calls, checking that the results match.

## Derivation workloads

The ordinary KDF run measures each enabled KBKDF mode with 32-byte and 1 KiB
outputs. Use `--hmac-derivations` to skip KBKDF and run just these cases.

- PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512 derives one digest block at 1 and
  1,000 iterations. The preflight compares the output with Python
  `hashlib.pbkdf2_hmac` and checks that reducing the allowed work by one call
  leaves the sentinel output unchanged.
- HKDF-SHA-256 expands an existing key to 32 bytes and 1 KiB.
- HMAC_DRBG with SHA-256 includes setup, generation and cleanup. Its deterministic
  input is for repeatable measurements only.

In hash rows, bytes count message input. In KDF and DRBG rows they count output.
Use operations per second for empty inputs and setup. Compare the same compiler,
profile, backend and flags in alternating runs. Report the median and spread over
at least seven pairs. Host CPU time cannot predict device cycles. Use the
[embedded measurements](benchmarking.md) for linked size and instruction counts.
