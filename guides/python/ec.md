<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a P-256 signature in Python

`verify_ecdsa` checks a digest using an uncompressed SEC 1 public key and
a fixed-width signature. This example verifies the message `sample` from
RFC 6979 Appendix A.2.5.

Use the [full Python build](/python/api/). From the repository root, run
`python ec.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import Crypto, Curve, Digest

crypto = Crypto(sys.argv[1])
key = bytes.fromhex(
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
signature = bytes.fromhex(
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
digest = crypto.digest(Digest.SHA256, b"sample")
if not crypto.verify_ecdsa(Curve.P256, key, digest, signature):
    raise RuntimeError("Signature rejected")
print("P-256 signature verified")
```

## Check the byte formats

The public key starts with `04`, followed by the 32-byte X and Y coordinates.
The 64-byte signature contains two 32-byte integers, `r` followed by `s`. Preserve
leading zero bytes in each fixed-width field.

For a DER signature, decode its integers with `crypto.der_ecdsa_signature`
before converting to the required widths. Hash the original message once.
A false result rejects the signature. Bind the key to a trusted identity
separately, for example with [certificate validation](/python/x509-path/).
