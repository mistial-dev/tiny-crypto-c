<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Set explicit parser limits, allocate frame storage and initialize a work counter. Use the DER payload for read and the encapsulated content for read_content.

```cpp
auto status = tiny_crypto::lds::read(der, limits, frames, work, object);
```

Keep the encoded bytes alive while matching data group hashes. Authenticate the signed content and validate the signer before trusting any digest.

See the [C++ reference](/cpp/#credential-readers-and-validation) for the surrounding API.
