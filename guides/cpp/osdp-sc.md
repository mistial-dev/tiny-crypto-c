<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use size_t for the cleartext length and padded result. Calculate the encrypted size before filling in the packet length.

```cpp
auto status = tiny_crypto::osdp_ciphertext_size(length, padded);
```

Check the status and remaining frame capacity including the authentication code and trailer. Build the authenticated prefix using the final length.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
