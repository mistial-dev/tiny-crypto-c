<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Supply certificate revocation lists in Python

A certificate revocation list (CRL) names certificates that an issuer has
revoked. The first example reads one list and its signing key identifier.
The second supplies two lists to the certificate validator and checks what
happens when one is missing.

## Inspect the list number and signing key identifier

A list number identifies a particular CRL for one issuer and scope. A
serial number identifies a certificate issued by that authority. In the
synthetic list below, CRL number 7 contains one entry for certificate
serial number 1. The authority key identifier is a single byte, `42` in
hexadecimal. It helps locate the public key needed to verify the list.

Use the [full Python build](/python/api/). Save this as `inspect-crl.py`
and run `python inspect-crl.py "$LIB"`.

```python
import sys
from datetime import datetime, timezone
from tiny_crypto import Crypto, ParseLimits
from tiny_crypto_constants import Native

crypto = Crypto(sys.argv[1])
encoded = bytes.fromhex(
    "30753069020101300406022a03300c310a300806035504030c0141170d323630"
    "3130313030303030305a170d3236303230313030303030305a30143012020101"
    "170d3236303130313030303030305aa01c301a300a0603551d14040302010730"
    "0c0603551d2304053003800142300406022a0303020007"
)
limits = ParseLimits(256, 256, 128, 16, 10_000)
crl = crypto.x509_crl(encoded, limits)
if crl.version != 2 or crl.revoked is None:
    raise ValueError("Expected a version 2 list with revoked entries")
if crl.this_update != datetime(2026, 1, 1, tzinfo=timezone.utc):
    raise ValueError("Unexpected issue time")
if crl.next_update != datetime(2026, 2, 1, tzinfo=timezone.utc):
    raise ValueError("Unexpected next update")

fields = crypto.x509_crl_extensions(crl.extensions, limits._replace(work=crl.remaining))
required = Native.X509_CRL_EXT_NUMBER | Native.X509_CRL_EXT_AUTHORITY
if fields.present & required != required or fields.unknown_critical_oid is not None:
    raise ValueError("Unexpected CRL extensions")
if fields.number is None or fields.authority.key_identifier is None:
    raise ValueError("Missing list number or authority key identifier")
number = int.from_bytes(fields.number, "big")
key_id = fields.authority.key_identifier.hex()
if number != 7 or key_id != "42":
    raise ValueError("Unexpected list number or key identifier")

try:
    crypto.x509_crl(encoded[:-1], limits)
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated CRL")

print(f"CRL: version {crl.version}, list {number}, key ID {key_id}")
```

Expect `CRL: version 2, list 7, key ID 42`.

`x509_crl` reads a complete DER list and checks the structure of each
entry. Pass `crl.extensions` directly to `x509_crl_extensions`. It includes
the sequence wrapper. A missing sequence gives `None`, which the second
reader accepts. Both readers return views of the original bytes. Keep
`crl.tbs` intact for signature verification.

The limits allow 256 bytes each for the input and individual values,
128 elements and 16 levels of nesting. Passing `crl.remaining` to the
second call shares the 10,000 work units across both reads. The host
library reserves space for up to 32 nesting levels and 128 extension
identifiers. Exceeding a limit raises `OverflowError`. A malformed list
or duplicate extension raises `ValueError`.

This sample has a one-byte placeholder signature. The metadata alone
cannot establish who issued the list or whether it applies to a given
certificate. Use the validator to check the signature, trust chain,
scope and freshness.

## Supply the required lists to the validator

For this NIST PKITS path, supply the root's list for the issuing CA and
the issuing CA's list for the end certificate.

From the repository root, run
`python x509-crl.py "$LIB"` with the following script.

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
leaf = cert("ValidCertificatePathTest1EE")
candidates = (issuer, root)
incomplete = Trust((root,), candidates, (root_crl,))
try:
    crypto.validate_certificate(leaf, incomplete, at)
except ValidationError as error:
    if error.status != Host.UNAVAILABLE:
        raise
else:
    raise RuntimeError("Missing issuer CRL went undetected")

complete = Trust((root,), candidates, (root_crl, issuer_crl))
report = crypto.validate_certificate(leaf, complete, at)
if not report.revocation_checked:
    raise RuntimeError("Incomplete revocation coverage")
print("Both CRLs checked")
```

## Diagnose missing evidence

The first check raises `Host.UNAVAILABLE` (17). The root's list covers
the issuing authority. To check the end certificate, the validator also
needs the list signed by that authority. Adding it lets the same certificate
pass at the same evaluation time.

Provide DER-encoded CRLs and include their signing certificates in
`candidates`. Refresh the lists before they expire. See
[revocation results](/python/x509-revocation/) for a certificate explicitly
listed as revoked.
