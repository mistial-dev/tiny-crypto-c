<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Set a work limit for PBKDF2

A file header tells you how to derive a key from a password. It includes a
salt, an iteration count and a key length. Before you spend time deriving
the key, check how much work the file asks for.

PBKDF2 with HMAC-SHA-256 produces 32 bytes per block. A request for **33
bytes** needs a second block for the last byte. At 10 iterations per block,
that costs 20 HMAC calls. Try a budget of 19 first, then 20 with the same
inputs. The second call should produce the following 33 bytes.

```text
23ce86ad987b9b90be014d07a1a1f076af0ca77a7028a175a8b03d23cd40bf124f
```

## Check both sides of the limit

These public test inputs use a small iteration count so you can check
the arithmetic. The password is the seven ASCII bytes of `example`.
The salt is 16 copies of the byte `0x51`.

Use the [full build](/cpp/examples/) or enable PBKDF2, HMAC and SHA-256.
Save the example as `derive.cpp` and set `prefix` to the installation directory.

```sh
c++ -std=c++11 -I"$prefix/include" derive.cpp "$prefix/lib/libtiny-crypto-c.a" -o derive
./derive
```

The output buffer's capacity selects the key length. Give it separate
storage from the password and salt. A budget error leaves the buffer
untouched.

```cpp
#include <tiny_crypto/pbkdf2.hpp>
#include <stdio.h>
#include <string.h>

namespace tc = tiny_crypto;
int main(void)
{
    const uint8_t password[] = "example";
    uint8_t salt[16], key[33], original[33];
    memset(salt, 0x51, sizeof salt);
    memset(original, 0xa5, sizeof original);
    memcpy(key, original, sizeof key);
    const tc::bytes input = {password, sizeof password - 1};
    const tc::bytes salt_bytes = {salt, sizeof salt};
    const tc::buffer output = {key, sizeof key};

    int ok = tc::pbkdf2_hmac_sha256_derive_bounded(input, salt_bytes, 10, 19, output)
             == TC_RESULT_LIMIT && memcmp(key, original, sizeof key) == 0;
    if (ok)
        ok = tc::pbkdf2_hmac_sha256_derive_bounded(input, salt_bytes, 10, 20, output)
             == TC_OK;
    if (ok) {
        for (size_t i = 0; i < sizeof key; ++i)
            printf("%02x", (unsigned)key[i]);
        putchar('\n');
    }
    tc::secure_zero(output);
    return ok ? 0 : 1;
}
```


## Compare the cost of a 33-byte key

The file format tells you which hash to use. Changing it changes the key,
even if you keep the password, salt and iteration count the same.
For this exercise, hold those three inputs fixed and try each supported
hash in a separate run of PBKDF2.

| HMAC hash | Bytes per block | Blocks for 33 bytes | Calls at 10 iterations |
| --- | ---: | ---: | ---: |
| SHA-1 | 20 | 2 | 20 |
| SHA-224 | 28 | 2 | 20 |
| SHA-256 | 32 | 2 | 20 |
| SHA-384 | 48 | 1 | 10 |
| SHA-512 | 64 | 1 | 10 |

Use the [full build](/cpp/examples/) for this second program. The
SHA-256 line should match the first example. For SHA-384 and SHA-512,
one block already contains all 33 bytes, so a budget of 10 works.

```cpp
#include <tiny_crypto/pbkdf2.hpp>
#include <stdio.h>
#include <string.h>

namespace tc = tiny_crypto;

static void show(const char *hash, tc::buffer result)
{
    printf("%s ", hash);
    for (size_t i = 0; i < result.capacity; ++i)
        printf("%02x", (unsigned)result.data[i]);
    putchar('\n');
    tc::secure_zero(result);
}

int main(void)
{
    const uint8_t text[] = "example";
    uint8_t salt_data[16], key[33];
    memset(salt_data, 0x51, sizeof salt_data);
    const tc::bytes password = {text, sizeof text - 1};
    const tc::bytes salt = {salt_data, sizeof salt_data};
    const tc::buffer output = {key, sizeof key};

    if (tc::pbkdf2_hmac_sha1_derive_bounded(password, salt, 10, 20, output) != TC_OK)
        return 1;
    show("sha1", output);
    if (tc::pbkdf2_hmac_sha224_derive_bounded(password, salt, 10, 20, output) != TC_OK)
        return 1;
    show("sha224", output);
    if (tc::pbkdf2_hmac_sha256_derive_bounded(password, salt, 10, 20, output) != TC_OK)
        return 1;
    show("sha256", output);
    if (tc::pbkdf2_hmac_sha384_derive_bounded(password, salt, 10, 10, output) != TC_OK)
        return 1;
    show("sha384", output);
    if (tc::pbkdf2_hmac_sha512_derive_bounded(password, salt, 10, 10, output) != TC_OK)
        return 1;
    show("sha512", output);
    return 0;
}
```

## Read a file safely

Set a maximum HMAC budget in your application. Computing the budget from
the file's iteration count would let the file choose the limit. Check the
salt, password and requested key lengths before allocating memory. Also
enforce your minimum iteration policy when creating new records.

Only print derived bytes for public test inputs. A successful derivation
gives you key bytes even for a wrong password. Use the file format's
[authentication check](/cpp/aead/) before using the decrypted content.
If the input is already a shared secret, check whether the format calls for
[HKDF](/cpp/hkdf/) instead.
