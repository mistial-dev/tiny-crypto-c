<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A byte span describes memory you own. Pass `tiny_crypto::bytes` for input
and `tiny_crypto::buffer` for writable output. Both take a pointer and a
length in bytes. A fixed-size array lets the wrapper infer the length.
Keep the storage alive while any view into it is in use.

For SHA-256, include `<tiny_crypto/hash.hpp>`. Give `message` the bytes
you want to hash and declare `uint8_t digest[tiny_crypto::SHA256::digest_size]`.
The hash object keeps the running state between calls.

```cpp
tiny_crypto::SHA256 hash;
auto status = hash.update(message);
if (status == TC_OK)
    status = hash.finish(digest);
```

Call `update` for each chunk in order. Stop on the first error and return
that status to the caller. After the last successful update, `finish`
writes the 32-byte digest. Read it only if `status == TC_OK`. The destructor
wipes the hash state when the object goes out of scope. The digest array
belongs to you.

## Set limits for more expensive operations

A parser may also ask for scratch storage and a work counter. Storage
bounds how much the parser can hold at once. Work bounds how much it
can process over time. For example, the [LDS reader](/cpp/lds/) can
search an object for several hashes using the same counter. Set the
budget before the first search and pass the remaining balance to the
next one. If it runs out, report an incomplete check.

See the [C++ reference](/cpp/#quick-start) for the surrounding API.
