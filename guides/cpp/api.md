<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Keep a SHA256 object on the stack and pass a byte span for each part of the message. Allocate a 32-byte digest array.

```cpp
tiny_crypto::SHA256 hash;
auto status = hash.update(message);
if (status == TC_OK)
    status = hash.finish(digest);
```

Propagate the first error to the caller. Finish once after the final chunk and keep the destination in the caller’s scope.

See the [C++ reference](/cpp/#quick-start) for the surrounding API.
