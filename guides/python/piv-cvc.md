<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the card’s secure messaging certificate in Python

A reader needs to know whose public key it received before it uses that key
to set up a private conversation with a card. A card verifiable certificate
(CVC) ties the public key to a card identifier. A content signer vouches for
that connection by signing the certificate.

This example uses a captured card and a test issuer from the repository.
The file name contains `7f21`, the tag that marks the start of the CVC.
The capture has a direct signature, so the reader can go straight from
the card to its content signer.

## Reproduce the test card check

Use the [full Python build](/python/api/). Save the program as `check_cvc.py`
and run `python check_cvc.py "$LIB"` from the repository root.

The fixture supplies an evaluation date and an expected card identifier.
It lacks a revocation list for the signer. The first attempt uses the
default policy and stops at that missing evidence. The second uses
`WHEN_AVAILABLE` to exercise the signatures in this test fixture.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import (
    CardProfile, Crypto, Curve, ParseLimits, Revocation, Status, Trust, ValidationError,
)

crypto = Crypto(sys.argv[1])
vectors = Path("tests/vectors")
capture = vectors / "piv/vci_trust_anchors/card-2-direct"
card = (capture / "secure-messaging-cvc-7f21.bin").read_bytes()
signer = (capture / "content-signing-certificate.der").read_bytes()
issuer = (vectors / "x509/ocsp/sd33/card04_issuer.der").read_bytes()
trust = Trust((issuer,))
at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
expected = bytes.fromhex("44be53852e86434db45eb3e09fcc0dca")
profile = CardProfile.PIV

view = crypto.piv_cvc(card)
print("Claimed card ID", view.subject.hex())
try:
    crypto.validate_piv_cvc(
        card, signer, Curve.P384, trust, at, profile=profile, expected_uuid=expected
    )
except ValidationError as error:
    if error.status != Status.UNAVAILABLE:
        raise
    print("Missing revocation evidence in this fixture")
else:
    raise AssertionError("Expected the fixture to lack revocation evidence")

# Test fixture only. Keep the default evidence requirement for a live reader.
policy = Revocation.WHEN_AVAILABLE
verified = crypto.validate_piv_cvc(
    card, signer, Curve.P384, trust, at, profile=profile, expected_uuid=expected,
    revocation=policy,
)
print("Verified card ID", verified.card.subject.hex())

# To inspect the signer's result separately, split the same check into two steps.
report = crypto.validate_piv_content_signer(
    signer, trust, at, profile=profile, revocation=policy
)
print("Revocation checked", report.revocation_checked)
limits = ParseLimits(8192, 8192, 4096, 32, report.remaining)
chain = crypto.verify_piv_cvc_chain(
    card, signer, Curve.P384, limits, expected_uuid=expected
)
if chain is None or chain.card.public_key != verified.card.public_key:
    raise ValueError("The two checks disagree about the card key")
```

Both ID lines should end in `44be53852e86434db45eb3e09fcc0dca`.
The first line shows what the card claims. The second tells you the
signature checks passed and the ID matched the one you supplied.
`Revocation checked False` records the remaining gap in the test evidence.

## Choose the check for your reader

Use `validate_piv_cvc` for a single decision. Supply your configured trust
anchors, the evaluation time, current revocation evidence and the curve
selected for the exchange. Obtain the expected UUID from an independently
authenticated record. Copying it from the CVC would compare the card's
claim with itself. An empty UUID omits the identifier check.

If a separate intermediate CVC connects the signer to the card, pass its
complete bytes as `intermediate=` to either chain check. Keep the original
signed bytes intact. The fields returned by `piv_cvc` are read-only views
into those bytes.

Use the two-step form when you need the signer's trust anchor or revocation
result. Pass the same signer bytes to both calls. A rejected chain returns
`None`. An exhausted work budget raises `OverflowError`. Stop the exchange
in either case. After a successful check, the reader still needs key
confirmation from the card before it can exchange protected messages.
