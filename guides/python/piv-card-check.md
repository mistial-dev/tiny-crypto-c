<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Validate a PIV authentication certificate in Python

For PIV authentication in slot 9A, pass the card's unique identifier
from the Cardholder Unique Identifier (CHUID) as `card_guid`. The validator
uses it to check that the certificate belongs to the same card.
This synthetic TWIC fixture exercises the PIV application
under the explicit TWIC reader policy.

Use the [full Python build](/python/api/). From the repository root, run
`python piv-card-check.py "$LIB"` with the following script.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, Trust, CardKey, CardProfile, ChuidProfile

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/twic/synthetic/nexgen")

def read(name):
    return (base / name).read_bytes()

root = read("root.der")
issuer = read("issuer.der")
at = datetime(2026, 1, 1, tzinfo=timezone.utc)
trust = Trust((root,), (issuer, root), (read("root-crl.der"), read("issuer-crl.der")))
chuid = crypto.chuid(read("signed-chuid.bin"), ChuidProfile.TWIC_SIGNED)
report = crypto.validate_card_certificate(
    read("piv-auth.der"), trust, at,
    profile=CardProfile.PIV,
    key_reference=CardKey.PIV_AUTHENTICATION,
    card_guid=bytes(chuid.card_uuid),
    twic_reader_policy=True,
)
if not report.validation.revocation_checked:
    raise RuntimeError("Missing revocation coverage")
print("PIV authentication certificate verified")
```

## Select the role from the card operation

The example uses the 16-byte card UUID. Authenticate the CHUID separately
before relying on it. Use the default reader policy for ordinary PIV cards.
The TWIC policy here applies to a PIV certificate on the TWIC test card.

For [slot 9E](/python/credential-validation/), select
`CardKey.CARD_AUTHENTICATION` and omit `card_guid`. Certificate validation
does not establish live possession of the private key. Require a separate
challenge and verify the card's response.
