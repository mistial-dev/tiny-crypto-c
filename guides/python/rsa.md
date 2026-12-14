<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in Python

Use `verify_rsa_v15` when the protocol specifies PKCS #1 v1.5.
The following example loads a valid RSA-2048 signature from the Wycheproof
corpus and checks that the same signature fails for a different message.

Use the [full Python build](/python/api/). From the repository root, run
`python rsa.py "$LIB"` with the following script.

```python
import json
import sys
from pathlib import Path
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
vectors = Path("tests/vectors/wycheproof/testvectors_v1")
document = json.loads((vectors / "rsa_signature_2048_sha256_test.json").read_bytes())
group = document["testGroups"][0]
case = next(t for t in group["tests"] if t["result"] == "valid" and t["msg"] == "54657374")
key = group["publicKey"]
modulus = bytes.fromhex(key["modulus"]).lstrip(b"\x00")
exponent = bytes.fromhex(key["publicExponent"])
signature = bytes.fromhex(case["sig"])

def verify(message):
    digest = crypto.digest(Digest.SHA256, message)
    return crypto.verify_rsa_v15(Digest.SHA256, modulus, exponent, digest, signature)

if not verify(b"Test") or verify(b"test"):
    raise RuntimeError("Unexpected RSA verification result")
print("RSA signature verified")
```

## Choose the padding scheme

The two calls differ only in the case of the first letter. Changing
`T` to `t` changes the SHA-256 digest, so only the first call should pass.

Supply the modulus and exponent as minimal unsigned big-endian integers.
Keep the signature at its full modulus width. A bad signature returns
`False`. A digest of the wrong length raises `ValueError`.

For RSA-PSS use `verify_rsa_pss` with the protocol's `mgf_hash` and
`salt_length`. Choose the scheme from the signed format and policy.
Reject a mismatch without retrying another scheme.
