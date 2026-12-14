<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a detached CHUID signature in Python

A signed Cardholder Unique Identifier (CHUID) stores its signature apart
from the bytes it covers. This example uses a synthetic TWIC object and
checks that changing one signed part invalidates the message.

Use the [full Python build](/python/api/). From the repository root, run
`python validation.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, Trust, ChuidProfile, CmsAttributeOids, ValidationError

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/twic/synthetic/nexgen")

def read(name):
    return (base / name).read_bytes()

root = read("root.der")
issuer = read("issuer.der")
at = datetime(2026, 1, 1, tzinfo=timezone.utc)
signer = read("signer.der")
trust = Trust(
    (root,), (signer, issuer, root),
    (read("root-crl.der"), read("issuer-crl.der")),
)
chuid = crypto.chuid(read("signed-chuid.bin"), ChuidProfile.TWIC_SIGNED)
if chuid.signature is None:
    raise ValueError("Missing CHUID signature")
parts = tuple(bytes(part) for part in chuid.signed_content)

def verify(content):
    return crypto.validate_cms(
        bytes(chuid.signature), bytes.fromhex("6086480165030601"), trust, at,
        detached=content, attribute_oids=CmsAttributeOids.PIV_TWIC,
    )

if not verify(parts).revocation_checked:
    raise RuntimeError("Incomplete revocation evidence")
try:
    verify((b"changed", *parts[1:]))
except ValidationError:
    print("Original verified, changed content rejected")
else:
    raise RuntimeError("Changed CHUID accepted")
```

## Preserve the signed parts

Convert each borrowed view to `bytes` and retain the original order.
Rebuilding TLVs from decoded field values can change the signed encoding.
The detached input accepts up to 128 parts. The second call replaces
the first part while keeping the signature and the rest of the content
unchanged. A rejection shows why the reader must preserve every part.

The example catches `ValidationError` only for the deliberately changed
message. Let a rejection of the original message stop processing. For
attached data, omit `detached` as in the [CMS example](/python/cms/).
