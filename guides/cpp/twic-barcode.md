<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Pass the complete decoded barcode to the AAMVA reader, including the
original line endings. The directory gives each subfile's offset in bytes.
In the example, `ID00310009` places the nine-byte ID subfile at offset
31. Changing line endings can shift the fields away from those offsets.

```cpp
auto status = tiny_crypto::aamva::find_subfile(payload, "ID", subfile);
```

After `TC_TLV_OK`, pass `subfile` and a three-character field name to
`aamva::find_field`. The field `DAQ` contains `123` in this test. Both
views point into the original barcode, so keep the buffer alive and
unchanged while reading them.

A missing field returns `TC_TLV_END` and can leave a previous result
in the output. Check the status after every lookup. For a TWIC privacy
key, look for field `ZTA` in subfile `ZT`.

See the [C++ reference](/cpp/#card-data-and-checksums) for the surrounding API.
