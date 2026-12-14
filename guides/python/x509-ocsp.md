<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check an OCSP response for a card certificate in Python

The Online Certificate Status Protocol (OCSP) lets a reader check the
status of a particular certificate. An OCSP responder can also return a
short reply saying it cannot answer the request. Read the response code
before looking for a signed statement about the certificate.

## Write a request and read a retry response

An OCSP request identifies the certificate by its serial number and two
hashes that identify its issuer. This example uses repeated bytes as
stand-ins for the hashes and asks about serial number 7. The reply is a
five-byte test message. Both steps run offline.

Use the [full Python build](/python/api/). Save this as `ocsp-request.py`
and run `python ocsp-request.py "$LIB"`.

```python
import sys
from tiny_crypto import Crypto, Digest, ParseLimits
from tiny_crypto import X509OcspResponseCode

crypto = Crypto(sys.argv[1])
name_hash = b"\x11" * 32
key_hash = b"\x22" * 32
serial = b"\x07"
request = crypto.x509_ocsp_request_write(Digest.SHA256, name_hash, key_hash, serial)
if len(request) != 96:
    raise ValueError("Unexpected request length")

limits = ParseLimits(256, 256, 128, 16, 10_000)
encoded = bytes.fromhex("30030a0103")
reply = crypto.x509_ocsp_response(encoded, limits, max_responses=1)
if reply.code != X509OcspResponseCode.TRY_LATER or reply.responses is not None:
    raise ValueError("Expected a retry response without certificate status")

try:
    crypto.x509_ocsp_response(encoded[:-1], limits, max_responses=1)
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated response")

print(f"OCSP: {len(request)} request bytes, try later")
```

Expect `OCSP: 96 request bytes, try later`. A retry response leaves the
certificate's status unresolved. The missing signed fields are `None`.
A truncated message raises `ValueError`. Exhausting the parsing limits,
response count or work budget raises `OverflowError`.

## Prepare the request inputs

For a real request, use the certificate being checked and its issuer from
the validated path. Use the same hash algorithm for both digests.

1. Hash the complete DER encoding of the issuer name in the certificate
   being checked. Keep the original tag, length and value.
2. Hash the public key bits from the issuer's certificate. Take the
   `subjectPublicKey` BIT STRING payload, excluding its tag, length and
   initial unused-bit count.
3. Pass the contents of the serial number INTEGER from the certificate
   being checked. Preserve a leading `00` byte when it keeps the number
   positive.

The example omits the nonce. If your protocol requires one, supply 32 to
128 fresh random bytes with the `nonce` keyword and require the same bytes
in the authenticated response.

## Verify the response for a card certificate

`X509_OCSP_SUCCESSFUL` means the responder returned a signed response.
The parser exposes views into the original bytes. Keep those bytes
unchanged for validation. Check the signature, responder authority,
certificate identifier and freshness before using the reported status.

Here the issuer signs two test responses about the same NEXGEN card.
The root's certificate revocation list covers the issuer in both checks.

From the repository root, run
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
