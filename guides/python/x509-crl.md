<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Supply certificate revocation lists in Python

A certificate revocation list (CRL) covers certificates issued by its
signer. For this NIST PKITS path, supply the root's list for the issuing CA
and the issuing CA's list for the end certificate.

Use the [full Python build](/python/api/). From the repository root, run
`python x509-crl.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto_constants import Host
from tiny_crypto import Crypto, Trust, ValidationError

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/x509/nist/pkits")

def cert(name):
    return (base / "certs" / (name + ".crt")).read_bytes()

root = cert("TrustAnchorRootCertificate")
issuer = cert("GoodCACert")
at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
root_crl = (base / "crls/TrustAnchorRootCRL.crl").read_bytes()
issuer_crl = (base / "crls/GoodCACRL.crl").read_bytes()
leaf = cert("ValidCertificatePathTest1EE")
candidates = (issuer, root)
incomplete = Trust((root,), candidates, (root_crl,))
try:
    crypto.validate_certificate(leaf, incomplete, at)
except ValidationError as error:
    if error.status != Host.UNAVAILABLE:
        raise
else:
    raise RuntimeError("Missing issuer CRL went undetected")

complete = Trust((root,), candidates, (root_crl, issuer_crl))
report = crypto.validate_certificate(leaf, complete, at)
if not report.revocation_checked:
    raise RuntimeError("Incomplete revocation coverage")
print("Both CRLs checked")
```

## Diagnose missing evidence

The first check raises `Host.UNAVAILABLE` (17). The root's list covers
the issuing authority. To check the end certificate, the validator also
needs the list signed by that authority. Adding it lets the same certificate
pass at the same evaluation time.

Provide DER-encoded CRLs and include their signing certificates in
`candidates`. Refresh the lists before they expire. See
[revocation results](/python/x509-revocation/) for a certificate explicitly
listed as revoked.
