<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in C++

Protect a content key under a key-encryption key (KEK) with RFC 3394 KW
or RFC 5649 KWP. Enable `TINY_CRYPTO_ENABLE_AES` and
`TINY_CRYPTO_AES_ENABLE_KW`. The C++11 wrappers borrow their inputs.

## Store and recover a 32-byte key

Array references enforce the content key and recovery buffer sizes.
The 16-byte KEK in the runnable example selects AES-128. The content
key can have a different length. For this 32-byte input, KW adds eight
bytes of overhead. Store the resulting 40 bytes separately from the KEK.

```cpp
#include <tiny_crypto/aes_kw.hpp>

TC_status store_and_recover(tiny_crypto::bytes kek,
                            const uint8_t (&key)[32],
                            uint8_t (&recovered)[32])
{
    uint8_t wrapped[TC_AES_KW_WRAPPED_BYTES(sizeof key)];
    const auto status = tiny_crypto::aes_kw_wrap(
        kek, {key, sizeof key}, {wrapped, sizeof wrapped});
    if (status != TC_OK)
        return status;
    return tiny_crypto::aes_kw_unwrap(
        kek, {wrapped, sizeof wrapped}, {recovered, sizeof recovered});
}
```

Read the output only on `TC_OK`. After use, wipe it with
`tiny_crypto::secure_zero({recovered, sizeof recovered})`.
For a 13-byte KWP input, allocate 24 wrapped bytes and 16 bytes for
recovery. Pass a separate `size_t` by reference and consume the first
13 recovered bytes on success. A failed unwrap preserves the previous length.

## Wrap and verify

Save this as `wrap.cpp` in the repository root. The [C++11 wrappers](/cpp/)
borrow the arrays for each call. Both examples use public test values.
KWP recovers the original 13 bytes in a 16-byte working buffer.

```cpp
#include <tiny_crypto/aes_kw.hpp>

int main()
{
    namespace tc = tiny_crypto;
    const uint8_t kek_data[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const uint8_t key_data[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    const uint8_t kw[] = {
        0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
        0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
        0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5
    };
    const uint8_t kwp[] = {
        0x4d, 0x59, 0x9c, 0xbe, 0x3a, 0xbe, 0x0c, 0x9f,
        0x59, 0xb9, 0x40, 0x77, 0xc7, 0x7d, 0x3d, 0x8b,
        0x0c, 0x86, 0x2b, 0xe0, 0xf7, 0xeb, 0x09, 0x3a
    };
    const tc::bytes kek{kek_data, sizeof kek_data};
    const tc::bytes key{key_data, sizeof key_data};
    const tc::bytes short_key{key_data, 13};
    uint8_t wrapped[TC_AES_KW_WRAPPED_BYTES(sizeof key_data)] = {};
    uint8_t recovered[TC_AES_KW_UNWRAPPED_BYTES(sizeof wrapped)];
    const tc::buffer output{wrapped, sizeof wrapped};
    const tc::bytes input{wrapped, sizeof wrapped};
    const tc::buffer work{recovered, sizeof recovered};

    bool ok = tc::aes_kw_wrap(kek, key, output) == TC_OK &&
              tc::ct_equal(input, {kw, sizeof kw}) == TC_OK &&
              tc::aes_kw_unwrap(kek, input, work) == TC_OK &&
              tc::ct_equal({recovered, sizeof recovered}, key) == TC_OK;
    wrapped[0] ^= 1;
    ok = ok && tc::aes_kw_unwrap(kek, input, work) == TC_MISMATCH;

    size_t written = 0;
    ok = ok && tc::aes_kwp_wrap(kek, short_key, output) == TC_OK &&
         tc::ct_equal(input, {kwp, sizeof kwp}) == TC_OK &&
         tc::aes_kwp_unwrap(kek, input, work, written) == TC_OK &&
         tc::ct_equal({recovered, written}, short_key) == TC_OK;
    wrapped[0] ^= 1;
    ok = ok && tc::aes_kwp_unwrap(kek, input, work, written) == TC_MISMATCH;
    tc::secure_zero(work);
    return ok ? 0 : 1;
}
```

## Build and run

```sh
cmake -S . -B build-kw -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_AES_ENABLE_KW=ON
cmake --build build-kw
cmake --install build-kw --prefix "$PWD/build-kw/install"
c++ -std=c++11 -Ibuild-kw/install/include wrap.cpp \
  build-kw/install/lib/libtiny-crypto-c.a -o build-kw/wrap
./build-kw/wrap
```

The program exits with status zero when both round trips pass and both
modified wraps return `TC_MISMATCH`. Read `written` only after `TC_OK`.
KWP leaves it unchanged on failure.
