<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Building and integrating

tiny-crypto-c builds as a static C99 library with optional C++11 header wrappers. Public headers
live under `src/tiny_crypto/`, matching the Arduino library layout.

- C code includes `<tiny_crypto/tiny_crypto.h>` or an individual module header.
- C++ code includes `<tiny_crypto/tiny_crypto.hpp>` or an individual `.hpp` wrapper in namespace
  `tiny_crypto`.

## Make targets

Use Make to build or test the library on a host. The Makefile calls CMake and CTest.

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

For a standalone build, configure the features you need and build the archive.

```sh
cmake -S . -B build -DTINY_CRYPTO_ENABLE_HMAC=ON -DTINY_CRYPTO_AES_ENABLE_GCM=ON
cmake --build build
```

To build tiny-crypto-c with your application, add it as a subproject.

```cmake
add_subdirectory(path/to/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

Host tests and benchmarks default to `ON` in a top-level repository checkout and to `OFF` in a
subproject or source archive. Use a repository checkout to build host tests and benchmarks.

## Installing

After building, run `cmake --install build --prefix /path/to/install`. The install contains the
public headers, static archive, CMake package config, and generated `tiny_crypto/build_config.h`.
The generated header keeps structure layouts consistent with the archive in CMake and direct
consumers. A conflicting `-D` macro fails at compile time with
`"differs from the installed library configuration"`.

For a separate CMake project, set `CMAKE_PREFIX_PATH` to the install prefix when configuring.

```cmake
find_package(tiny-crypto-c CONFIG REQUIRED)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

Set `TINY_CRYPTO_BUILD_FFI=ON` to install the host shared library and its standalone ABI header
alongside the static package. [Building and loading the FFI](ffi.md)

## Direct-source builds

Projects that compile the C sources directly without CMake (such as Arduino or custom firmware
builds) define the `TC_*` macros documented in [`config.h`](../src/tiny_crypto/config.h) and
select a resource profile with `TC_RESOURCE_PROFILE=TC_RESOURCE_MICRO`, `TC_RESOURCE_MINI` or
`TC_RESOURCE_DESKTOP`.

With Microsoft Visual C++, pass `/Zc:preprocessor` when compiling against the
native C or C++ headers. The library's CMake target supplies this option.

See [Configuration](configuration.md) for all feature switches, resource profiles and tuning
options, and [Application targets](targets.md) for predefined algorithm sets.
