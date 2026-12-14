<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Pass the response data and both status bytes in one byte span. Strip any transport framing before decoding.

```cpp
auto status = tiny_crypto::apdu_response_read(encoded, response);
```

A successful decode can still carry a card error. Check the status word against the command contract and consume the data before reusing the receive buffer.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
