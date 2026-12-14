<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use a 16-byte output array for a legacy checksum. Pass the exact file bytes, including any line endings.

```cpp
auto status = tiny_crypto::MD5::digest(data, output);
```

Check TC_OK before formatting the digest. An authenticated release manifest should supply a stronger digest for integrity decisions.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
