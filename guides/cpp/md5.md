<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use MD5 when a legacy file format requires its checksum. Open the file
in binary mode so the operating system preserves the original line endings.
Give `data` the exact file bytes and reserve
`uint8_t output[tiny_crypto::MD5::digest_size]` for the 16-byte checksum.

```cpp
auto status = tiny_crypto::MD5::digest(data, output);
```

After `TC_OK`, format each byte as two hexadecimal digits if the file
format uses text. The three bytes `61 62 63` should give
`900150983cd24fb0d6963f7d28e17f72`. Including a terminating zero or
newline changes the result.

For a large file, call `update` for each chunk and `finish` once at the
end. The test below checks the same message in one piece and two chunks.
It also shows how `reset` discards a partial message. For release integrity,
check a [SHA-256 digest](/cpp/examples/) from an authenticated manifest.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
