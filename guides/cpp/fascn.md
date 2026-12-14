<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Create tiny_crypto::fascn::fields and pass exactly 25 bytes. Preserve leading zeroes when presenting individual identifier fields.

```cpp
auto status = tiny_crypto::fascn::read(encoded, fields);
```

After TC_TLV_OK, use fascn::write with a uint8_t[TC_FASCN_BYTES] to encode the fields again. Authenticate the enclosing credential before making an identity decision.

See the [C++ reference](/cpp/#card-data-and-checksums) for the surrounding API.
