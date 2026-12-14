<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an RFC 5914 trust anchor list in Python

An anchor can carry a public key without enough information to end an X.509 certificate path. This guide reads a synthetic TrustAnchorInfo, checks its key ID, and identifies the missing subject name before showing how to configure a trusted store.

## Inspect the list

```python
import sys
from tiny_crypto import Crypto, ParseLimits

crypto = Crypto(sys.argv[1])
encoded = bytes.fromhex("3015a2133011300c300506032a03040303000102040101")
limits = ParseLimits(256, 256, 128, 16, 0)
anchor, = crypto.x509_trust_anchors(encoded, limits, max_anchors=1)
if anchor.key_id != b"\x01" or not anchor.x509_unusable or anchor.name is not None:
    raise ValueError("Unexpected trust anchor")
try:
    crypto.x509_trust_anchors(bytes.fromhex("3000"), limits, max_anchors=1)
except ValueError:
    pass
else:
    raise ValueError("Accepted an empty trust anchor list")
print("Trust anchor: key ID 01, missing path controls")
```

The identifier names this record within its source. The parser does not decide whether the source is trusted. Authenticate the list and apply your application's trust policy before adding an eligible anchor to a store.

## Configure a store with a trusted test root

Put approved roots in `anchors`, issuer certificates in `candidates`, and revocation lists in `crls`. Each value is a complete DER record. This example uses the NIST PKITS test root.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, Trust

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/x509/nist/pkits")
cert = lambda name: (base / "certs" / f"{name}.crt").read_bytes()
crl = lambda name: (base / "crls" / f"{name}.crl").read_bytes()
root, issuer = cert("TrustAnchorRootCertificate"), cert("GoodCACert")
trust = Trust(anchors=[root], candidates=[issuer, root],
              crls=[crl("TrustAnchorRootCRL"), crl("GoodCACRL")])
at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
report = crypto.validate_certificate(cert("ValidCertificatePathTest1EE"), trust, at)
if report.anchor_index != 0 or not report.revocation_checked:
    raise ValueError("Path validation failed")
print("Selected anchor index", report.anchor_index)
```

The path result records which configured root ended the chain. Keep the root among candidates too when it signs a revocation list. A candidate can help build or verify a path without receiving anchor status.
