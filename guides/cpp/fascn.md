<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

The Federal Agency Smart Credential Number (FASC-N) packs nine fields
into 25 bytes. Pass the binary value from the card as `encoded` and
declare `tiny_crypto::fascn::fields fields{}` to receive the numbers.

```cpp
auto status = tiny_crypto::fascn::read(encoded, fields);
```

After `TC_TLV_OK`, the test card's `fields.credential` is the integer
`48796`. Display it as `048796` to preserve the six-digit field width.
For a [TWIC cancellation lookup](/cpp/twic/), use the entire authenticated
25-byte value. The printed credential number covers only one field.

To test a round trip, use `fascn::write` with a
`uint8_t encoded[TC_FASCN_BYTES]` array and compare all 25 bytes.
A short input gives `TC_TLV_INVALID`. A short destination gives
`TC_TLV_LIMIT`, so reserve the full size before writing.

See the [C++ reference](/cpp/#card-data-and-checksums) for the surrounding API.
