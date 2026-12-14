<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check an OCSP response for a card certificate in Python

The Online Certificate Status Protocol (OCSP) lets a reader check the
status of a particular certificate. Here the issuer signs two test responses
about the same NEXGEN card. The root's certificate revocation list covers
the issuer in both checks.

Use the [full Python build](/python/api/). From the repository root, run
`python x509-ocsp.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto_constants import Host
from tiny_crypto import Crypto, Trust, CardKey, CardProfile, ValidationError

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/twic/synthetic/nexgen")

def read(name):
    return (base / name).read_bytes()

root = read("root.der")
issuer = read("issuer.der")
at = datetime(2026, 1, 1, tzinfo=timezone.utc)
store = Trust((root,), (issuer, root), (read("root-crl.der"),))
card = read("card.der")

def check(filename):
    return crypto.validate_card_certificate(
        card, store, at,
        profile=CardProfile.TWIC_NEXGEN,
        key_reference=CardKey.CARD_AUTHENTICATION,
        ocsp=read(filename), max_responses=1,
    )

if not check("card-ocsp-good.der").validation.revocation_checked:
    raise RuntimeError("Incomplete revocation evidence")
try:
    check("card-ocsp-revoked.der")
except ValidationError as error:
    if error.status != Host.REVOKED:
        raise
    print("Revoked card rejected")
else:
    raise RuntimeError("Revoked card accepted")
```

The program prints `Revoked card rejected` only after the first response
passes and the second raises `ValidationError` with status `Host.REVOKED`.
Any other error stops the test.

## Bound the response

The test uses issuer-signed responses with one status entry. Supply the
response bytes and a positive `max_responses` together. The default
`max_certificates=0` excludes delegated responder candidates.

Use a trusted clock for live responses. The fixture date lets the two test
responses be checked under the same conditions. An explicit revoked result
remains a rejection even when CRLs are also available.
