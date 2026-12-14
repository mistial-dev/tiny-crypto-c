<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use the C++11 target and include the wrapper headers from the same build. Start with a three-byte message containing the ASCII bytes of abc.

```cpp
tiny_crypto::SHA256 hash;
auto status = hash.update(message);
if (status == TC_OK)
    status = hash.finish(digest);
```

The first four SHA-256 bytes are ba 78 16 bf. Split the message across two updates and compare the entire digest with the one-shot result to check chunk boundaries.

See the [C++ reference](/cpp/#quick-start) for the surrounding API.
