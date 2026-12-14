<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Validate an X.509 certificate path in Python

Start with the certificate you want to check (the leaf). The validator
looks for a chain of issuers leading back to a root your application
trusts. This example uses NIST PKITS path test 1 and checks revocation
for both the leaf and the intermediate issuer.

Use the [full Python build](/python/api/). From the repository root, run
`python x509-path.py "$LIB"` with the following script.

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
trust = Trust((root,), (issuer, root), (root_crl, issuer_crl))
leaf = cert("ValidCertificatePathTest1EE")
report = crypto.validate_certificate(leaf, trust, at)
if report.anchor_index != 0 or not report.revocation_checked:
    raise RuntimeError("Unexpected trust path")
print("Certificate path verified")
```

The example expects `anchor_index == 0` because the path ends at the first
entry in `trust.anchors`. The separate `revocation_checked` flag confirms
that the validator also checked revocation along the path.

## Supply the application policy

The fixed UTC time belongs to the test corpus. For a live decision, use a
trusted current time such as `datetime.now(timezone.utc).replace(microsecond=0)`.
The binding rejects naive datetimes and fractional seconds.

The default call validates a path. To constrain a certificate's purpose,
pass `purpose` as extended key usage OID value bytes and `key_usage` as the
required usage mask. Check any application identity, such as a host name,
separately. Use [card validation](/python/piv-card-check/) for PIV key roles.
