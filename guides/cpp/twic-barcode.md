<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Pass the complete AAMVA payload and a two-character subfile designator. Keep the scan buffer alive across field lookups.

```cpp
auto status = tiny_crypto::aamva::find_subfile(payload, "ID", subfile);
```

Check for TC_TLV_OK before calling aamva::find_field with the subfile and a field name such as DAQ. TC_TLV_END means the requested item is absent.

See the [C++ reference](/cpp/#card-data-and-checksums) for the surrounding API.
