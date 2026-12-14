<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Build an X.509 trust store in Python

Put the roots your application trusts in `anchors`, certificates to search
for issuers in `candidates` and certificate revocation lists in `crls`.
Pass each item as a complete DER-encoded `bytes` object.
This example uses the NIST PKITS test root and checks
that the store retains its own snapshot of the input list.

Use the [full Python build](/python/api/). From the repository root, run
`python x509-trust-anchors.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, Trust

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/x509/nist/pkits")

def cert(name):
    return (base / "certs" / (name + ".crt")).read_bytes()

root = cert("TrustAnchorRootCertificate")
issuer = cert("GoodCACert")
at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
root_crl = (base / "crls/TrustAnchorRootCRL.crl").read_bytes()
issuer_crl = (base / "crls/GoodCACRL.crl").read_bytes()
anchors = [root]
store = Trust(
    anchors=anchors,
    candidates=(issuer, root),
    crls=(root_crl, issuer_crl),
)
anchors.clear()
if store.anchors != (root,):
    raise RuntimeError("Trust anchor snapshot changed")
report = crypto.validate_certificate(cert("ValidCertificatePathTest1EE"), store, at)
print("Selected anchor index", report.anchor_index)
```

## Keep issuer discovery separate

The selected anchor index is zero. The root also appears in `candidates`
because it signs a revocation list. Adding an issuer to that sequence lets
the validator find it without granting it anchor status.

A store requires 1 to 32 anchors and accepts up to 128 candidates and 128
CRLs. Use a one-element tuple such as `(root,)` for a single root. Replace
the store when trust material changes. Keep test roots separate from the
anchors approved for your application.
