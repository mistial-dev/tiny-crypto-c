<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A tag-length-value (TLV) object starts with a tag identifying the field,
followed by the number of payload bytes and then the payload. Pass
`tag` in its encoded form. Keep both input spans separate from the
destination. Use `tlv::encoded_size` to size the entire object and
declare `size_t written = 0` for the result.

```cpp
auto status = tiny_crypto::tlv::encode(tag, value, TC_TLV_ISO7816, output, written);
```

For the ISO 7816 call above, tag `53` and payload `01 02` produce
`53 02 01 02`. Advance your output position by `written` only after
`TC_TLV_OK`. To nest objects, include each child's tag and length
when computing the parent's payload size.

The test below selects DER and encodes the two-byte string `2a 2b`
with tag `04`. The result needs four bytes. With only three available,
the encoder returns `TC_TLV_LIMIT` and leaves both the destination and
`written` unchanged.

See the [C++ reference](/cpp/#tlv-framing-and-der-values) for the surrounding API.
