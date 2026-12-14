<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an AAMVA barcode

## Distinguish an empty field from a missing one

The directory entry `ID00310015` points to a 15-byte subfile starting at
byte offset 31. Keep the original separators. Removing a carriage return
can shift every subfile that follows it.

Run this [standalone program](/c/examples/) with the full build. It
prints `VALUE` from field `DAB`. The preceding field `DAA` is present but
empty. A successful lookup returns a zero-length view in that case.
Looking up `DAC` or the `DL` subfile returns `TC_TLV_END` because each
is absent. Truncating the record by one byte produces `TC_TLV_INVALID`.

```c
#include <tiny_crypto/aamva.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
  const uint8_t payload[] = "@\n\x1e\rANSI 999999100001ID00310015IDDAA\nDABVALUE\r";
  const TC_bytes barcode = {payload, sizeof payload - 1};
  const TC_bytes truncated = {payload, barcode.length - 1};
  TC_bytes id, value, empty, unused;
  if (TC_AAMVA_subfile_find(barcode, "ID", &id) != TC_TLV_OK ||
      TC_AAMVA_field_find(id, "DAA", &empty) != TC_TLV_OK || empty.length != 0 ||
      TC_AAMVA_field_find(id, "DAB", &value) != TC_TLV_OK || value.length != 5 ||
      memcmp(value.data, "VALUE", 5) != 0)
    return 1;
  if (TC_AAMVA_field_find(id, "DAC", &unused) != TC_TLV_END ||
      TC_AAMVA_subfile_find(barcode, "DL", &unused) != TC_TLV_END ||
      TC_AAMVA_subfile_find(truncated, "ID", &unused) != TC_TLV_INVALID)
    return 2;
  if (fwrite(value.data, 1, value.length, stdout) != value.length)
    return 3;
  return putchar('\n') == EOF ? 3 : 0;
}
```

The array ends with a string terminator, so the program subtracts one
from its size. For a scanner, use the exact byte count it returned.
The subfile and field views borrow the original bytes. Read a view only
after `TC_TLV_OK` and finish using it before reusing the scanner buffer.
For a TWIC barcode, look for field `ZTA` in subfile `ZT`.
