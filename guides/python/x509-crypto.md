<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify one certificate signature in Python

`Crypto.x509_verify_signature` checks the signature over the original
TBSCertificate bytes using a public key from an issuer certificate. Supply
both complete DER files as `bytes`. A result of `True` answers one question,
whether the signature verifies with that key.

For a trust decision, call [`validate_certificate`](/python/x509-path/)
with your anchors, intermediate certificates, evaluation time and
revocation policy. A caller who supplies both certificates can choose the
signing key, so a matching signature alone cannot establish trust.

## Check a synthetic RSA signature

Follow the [Python build instructions](/python/api/) and run
`python verify.py "$LIB"` from the source root. This example uses the
synthetic NEXGEN card and its issuer. It flips one bit in the final
signature byte, leaving the certificate structure intact.

```python
from pathlib import Path
import sys
from tiny_crypto import Crypto, ParseLimits

crypto = Crypto(sys.argv[1])
fixtures = Path("tests/vectors/twic/synthetic/nexgen")
card = (fixtures / "card.der").read_bytes()
issuer = (fixtures / "issuer.der").read_bytes()
limits = ParseLimits(max_input=4096, max_value=4096, max_elements=1024,
                     max_depth=16, work=2_000_000)

if not crypto.x509_verify_signature(card, issuer, limits):
    raise ValueError("original certificate failed verification")

changed = card[:-1] + bytes([card[-1] ^ 1])
if crypto.x509_verify_signature(changed, issuer, limits):
    raise ValueError("modified signature verified")
print("Verified the original and rejected the modified signature.")
```

## Distinguish a rejection from an incomplete check

`False` covers a failed signature and malformed certificate data. Each call
starts with the work allowance in `ParseLimits`. The native verifier charges
for both inputs before checking the signature. The parser supports a
maximum nesting depth of 32.

Handle `OverflowError` as a resource limit and `NotImplementedError` as
an unavailable operation or algorithm. In either case, stop before using
the certificate. A policy that accepts an incomplete check would allow
the resource budget to determine who can authenticate.
