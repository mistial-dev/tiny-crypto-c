<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

To check your build, run the repository's SHA-256 example from the root.
It hashes the three ASCII bytes of `abc` in one call and again in two
parts, then compares both digests with the expected bytes.

```sh
cmake -S . -B build-example -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build-example --target test_example_sha256
ctest --test-dir build-example -R '^test_example_sha256$' --output-on-failure
```

The test calls the C functions from C++. To use the C++11 wrapper in your
own function, include `<tiny_crypto/hash.hpp>`. Set `message` to a
`tiny_crypto::bytes` view of the three input bytes and reserve
`uint8_t digest[32]` for the result.

```cpp
tiny_crypto::SHA256 hash;
auto status = hash.update(message);
if (status == TC_OK)
    status = hash.finish(digest);
```

Check that `status == TC_OK`. The digest in hexadecimal should be
`ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
If it differs, check whether a C string terminator or a newline slipped
into the input. Hashing `a` and then `bc` in two updates should give you
the same 32 bytes. Call `finish` once after both updates.

See the [C++ reference](/cpp/#quick-start) for the surrounding API.
