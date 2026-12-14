<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Keep the encoded tag and value outside the destination span. Pass the available capacity and a size_t for the number of bytes written.

```cpp
auto status = tiny_crypto::tlv::encode(tag, value, TC_TLV_ISO7816, output, written);
```

On TC_TLV_OK advance the enclosing writer by the reported count. Include the encoded tag and length when calculating the parent value length.

See the [C++ reference](/cpp/#tlv-framing-and-der-values) for the surrounding API.
