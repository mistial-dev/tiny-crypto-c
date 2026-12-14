<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encode a FASC-N in Python

A Federal Agency Smart Credential Number (FASC-N) occupies 25 bytes.
The `Fascn` named tuple represents its nine fields as decimal integers.
The encoder restores the fixed widths and check bits. Decoding the result
should give you the original nine numbers, including the fields omitted
from the printed prefix.

Use the [full Python build](/python/api/). From the repository root, run
`python fascn.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Fascn

crypto = Crypto(sys.argv[1])
fields = Fascn(
    agency=1, system=22, credential=333, series=4, issue=5,
    person=9999999999, category=6, organization=7777, association=8,
)
encoded = crypto.fascn_write(fields)
if len(encoded) != 25 or crypto.fascn_read(encoded) != fields:
    raise RuntimeError("FASC-N round trip failed")
print(f"{fields.agency:04d}-{fields.system:04d}-{fields.credential:06d}")
```

## Use the binary identifier for comparisons

The display prefix is `0001-0022-000333`. The remaining fields still matter
when comparing complete identifiers. Pass the original 25 bytes to a
[TWIC cancellation lookup](/python/twic-ccl/).

A malformed encoding or an out-of-range field raises `ValueError`. A decoded
identifier still needs an authenticated source such as a validated card
certificate.
