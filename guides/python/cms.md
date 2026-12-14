<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Validate attached CMS content in Python

The PIV Security Object carries a signed list of hashes. The list travels
inside a Cryptographic Message Syntax (CMS) message, so the verifier can
read it directly. This example checks the signature, the signer's
certificate chain and revocation evidence for the NEXGEN test card.

Use the [full Python build](/python/api/). From the repository root, run
`python cms.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, Trust, CmsAttributeOids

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
security = crypto.piv_security(read("piv-security.bin"))
expected_type = bytes.fromhex("2b1b010101")
report = crypto.validate_cms(
    bytes(security.cms), expected_type, trust, at,
    signer=signer, attribute_oids=CmsAttributeOids.PIV_TWIC,
)
if not report.revocation_checked:
    raise RuntimeError("Incomplete revocation evidence")
print("CMS signer and content verified")
```

## Choose the expected content type independently

Supply the object identifier (OID) value bytes required by the application,
excluding the DER tag and length. Taking the expected type from the message would allow the
message to choose the check. The PIV/TWIC attribute policy applies to this
credential format. Ordinary CMS messages use the default CMS policy.

Only the fixture's root is a trust anchor. The signer, issuers and CRL
signers are lookup candidates. Use an independently configured trust store
and current evaluation time in a reader. For external content see
[detached CMS validation](/python/validation/).
