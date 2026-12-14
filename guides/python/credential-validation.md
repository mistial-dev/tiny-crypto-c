<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Match a TWIC certificate to a card identifier in Python

The synthetic NEXGEN card has a card authentication certificate in slot 9E.
Validate the certificate for that role. Compare its full 25-byte credential
number (FASC-N) with the one in the Cardholder Unique Identifier (CHUID).
Then check the three fields the card UUID encodes, the agency, system
and credential numbers.

Use the [full Python build](/python/api/). From the repository root, run
`python credential-validation.py "$LIB"` with the following script.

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
report = crypto.validate_card_certificate(
    read("card.der"), trust, at, profile=CardProfile.TWIC_NEXGEN,
    key_reference=CardKey.CARD_AUTHENTICATION,
)
chuid = crypto.chuid(read("signed-chuid.bin"), ChuidProfile.TWIC_SIGNED)
if report.fascn is None or report.fascn != chuid.fascn:
    raise ValueError("FASC-N mismatch")
if not crypto.twic_uuid_match(chuid.card_uuid, report.fascn):
    raise ValueError("Card UUID mismatch")
print("Certificate and CHUID identifiers agree")
```

## Separate matching from authentication

`report.fascn` is a view into the validated certificate. `chuid.fascn`
comes from a parsed card object. The comparison checks consistency.
[Verify the CHUID signature](/python/validation/) independently and require
live proof that the card holds the corresponding private key.

Use the current time and trusted issuer material for a live check. The
fixed date and local root belong to this synthetic test.
