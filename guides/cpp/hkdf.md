<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Pass the salt, input key material and context as three independent byte spans. Give each purpose its own protocol-defined context.

```cpp
auto status = tiny_crypto::hkdf_sha256_derive(salt, secret, info, output);
```

A larger output span requests more key material. Pass a slice of exactly the required size and wipe the derived bytes after use.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
