<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Distinguish revoked certificates from missing evidence in Python

A revoked certificate and a certificate with no available revocation
evidence both fail the default policy. Use `ValidationError.status` to
record why. This example checks two different NIST PKITS certificates.

Use the [full Python build](/python/api/). From the repository root, run
`python x509-revocation.py "$LIB"` with the following script.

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
trust = Trust((root,), (issuer, root), (root_crl, issuer_crl))
without_lists = Trust((root,), (issuer, root))
cases = [
    ("InvalidRevokedEETest3EE", trust, Host.REVOKED),
    ("ValidCertificatePathTest1EE", without_lists, Host.UNAVAILABLE),
]
for name, store, expected in cases:
    try:
        crypto.validate_certificate(cert(name), store, at)
    except ValidationError as error:
        if error.status != expected:
            raise
        print(name, error.status)
    else:
        raise RuntimeError("Expected rejection")
```

## Keep the rejection reason

The first line ends in `16` (`Host.REVOKED`). The second ends in `17`
(`Host.UNAVAILABLE`) because the store lacks the required revocation lists.
A missing CRL calls for fresh evidence. An explicit revocation rejects the
certificate even when other evidence is optional.

`Revocation.REQUIRED` is the default. If your application deliberately
allows `Revocation.WHEN_AVAILABLE`, inspect `report.revocation_checked`
before claiming full coverage. Catch `ValidationError` before its parent
`ValueError` to preserve the native status.
