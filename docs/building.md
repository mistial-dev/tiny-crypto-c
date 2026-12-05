<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Building and integrating

tiny-crypto-c builds as a static C99 library with optional C++11 header wrappers. Public headers
live under `src/tiny_crypto/`, matching the Arduino library layout.

- C code includes `<tiny_crypto/tiny_crypto.h>` or an individual module header.
- C++ code includes `<tiny_crypto/tiny_crypto.hpp>` or an individual `.hpp` wrapper in namespace
  `tiny_crypto`.

## Make targets

The top-level `Makefile` drives CMake for host builds, tests, benchmarks and size reports:

```sh
make
make test            # quick suite, skips tests labelled extended
make test-full       # every test, including NIST CAVP and Wycheproof corpora
make test-sanitize   # address + undefined behavior sanitizers
make benchmark
make size
```

Make forwards every `TINY_CRYPTO_*` command-line variable to CMake:

```sh
make TINY_CRYPTO_ENABLE_HMAC=ON TINY_CRYPTO_AES_ENABLE_GCM=ON
```

## CMake

Configure and build directly with CMake:

```sh
cmake -S . -B build -DTINY_CRYPTO_ENABLE_HMAC=ON -DTINY_CRYPTO_AES_ENABLE_GCM=ON
cmake --build build
```

To embed tiny-crypto-c in a CMake project:

```cmake
add_subdirectory(path/to/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

When included as a subproject, host tests and benchmarks default to `OFF`.

## Installing

`cmake --install` installs the public headers, the static archive, a CMake package config and a
generated `tiny_crypto/build_config.h`. That header records the archive's compile-time
configuration so consumers using the installed headers without CMake observe the same structure
layouts. A `-D` macro that contradicts the recorded configuration fails at compile time with
`"differs from the installed library configuration"`.

## Direct-source builds

Projects that compile the C sources directly without CMake (such as Arduino or custom firmware
builds) define the `TC_*` macros documented in [`config.h`](../src/tiny_crypto/config.h) and
select a resource profile with `TC_RESOURCE_PROFILE=TC_RESOURCE_MICRO`, `TC_RESOURCE_MINI` or
`TC_RESOURCE_DESKTOP`.

See [Configuration](configuration.md) for all feature switches, resource profiles and tuning
options, and [Application targets](targets.md) for predefined algorithm sets.
