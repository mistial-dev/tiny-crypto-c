<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read a DER AlgorithmIdentifier in Python

An algorithm identifier carries an object identifier (OID) and optional
parameters. Applications often need to distinguish an omitted parameter
from an explicitly encoded ASN.1 NULL.

Use the [full Python build](/python/api/). From the repository root, run
`python der.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto

crypto = Crypto(sys.argv[1])
explicit = crypto.der_algorithm_identifier(bytes.fromhex("300606022a030500"))
absent = crypto.der_algorithm_identifier(bytes.fromhex("300406022a03"))

if explicit.oid != absent.oid or explicit.oid != bytes.fromhex("2a03"):
    raise RuntimeError("Unexpected object identifier")
if explicit.parameters != b"\x05\x00" or absent.parameters is not None:
    raise RuntimeError("Parameter encoding changed")
print(explicit.oid.hex())
```

## Keep the original encoding

The example OID `1.2.3` has value bytes `2a03`. `oid` excludes the tag and
length. `parameters` contains the entire encoded parameter, including its tag
and length, or `None` when omitted.

The result contains read-only `memoryview` objects. Copy a view with `bytes()`
if you need to release its backing buffer. Parsing identifies the algorithm.
Apply the parameter and key rules of your signature scheme before verification.
