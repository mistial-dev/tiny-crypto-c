<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an EAC card verifiable certificate in Python

An Extended Access Control (EAC) certificate names the issuer and holder,
describes the holder's public key and lists the holder's permissions.
This example reads a synthetic inspection terminal certificate, checks
its signature length against a separate issuer key and opens one
extension.

The certificate occupies 102 bytes. Its outer tag `7F21` contains a
94-byte body and a signature field. If you later verify a signature,
use `certificate.signed_data` exactly as returned. It includes the
body's tag `7F4E` and length. Rebuilding the body from decoded fields
could change the bytes.

Use the [full Python build](/python/api/). Save this as `eac-cvc.py` and
run `python eac-cvc.py "$LIB"`.

```python
import sys
from datetime import date
from tiny_crypto import Crypto, EacAlgorithm, EacRole, EacTerminalType, ParseLimits

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=256, max_value=256, max_elements=64, max_depth=8, work=0)
encoded = bytes.fromhex(
    "7f21637f4e5b5f2901004207444530303030317f4913060a04007f0007020202"
    "010181020ca18201115f2007444530303030327f4c0e060904007f0007030102"
    "015301005f25060204000202095f24060209000100016509730706022a038001"
    "2a5f37027878"
)
key = bytes.fromhex("7f4913060a04007f0007020202010181020ca1820111")

certificate = crypto.eac_cvc(encoded, limits)
if certificate.issuer != b"DE00001" or certificate.holder != b"DE00002":
    raise ValueError("Unexpected issuer or holder")
if (certificate.effective, certificate.expiration) != (date(2024, 2, 29), date(2029, 1, 1)):
    raise ValueError("Unexpected validity dates")
if certificate.role != EacRole.TERMINAL or certificate.terminal_type != EacTerminalType.IS:
    raise ValueError("Expected an inspection terminal")
if len(certificate.signed_data) != 94 or len(certificate.signature) != 2:
    raise ValueError("Unexpected body or signature length")

issuer = crypto.eac_cvc_public_key(key, limits)
if issuer.algorithm != EacAlgorithm.RSA_V15 or len(issuer.modulus) != 2:
    raise ValueError("Expected the two-byte test modulus")
crypto.eac_cvc_check_encoding(certificate, issuer)

extensions = crypto.eac_cvc_extensions(certificate.extensions, limits)
if len(extensions) != 1:
    raise ValueError("Expected one extension")
for extension in extensions:
    if extension.oid != bytes.fromhex("2a03") or extension.fields != bytes.fromhex("80012a"):
        raise ValueError("Unexpected extension")

try:
    crypto.eac_cvc(encoded[:-1], limits)
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated signature")

try:
    crypto.eac_cvc_extensions(certificate.extensions, limits._replace(max_elements=2))
except OverflowError:
    pass
else:
    raise ValueError("Exceeded the element limit")

holder = bytes(certificate.holder).decode("ascii")
print(f"EAC: {holder}, {len(certificate.signed_data)} signed bytes, {len(extensions)} extension")
```

Expect `EAC: DE00002, 94 signed bytes, 1 extension`.

## Interpret the width check

The sample reuses the same toy RSA key for the holder and issuer. In a
real chain, obtain the issuer's key separately. The issuer signed the
certificate, so its modulus determines the expected signature length.
Here both the modulus and placeholder signature are two bytes long.
Any two bytes would pass that length check. Signature verification,
issuer trust and checking the dates against the current day are separate
steps.

For an elliptic curve subject, `eac_cvc_check_encoding` checks the
length of the public point against the size of the field prime. If the
subject certificate omits its domain parameters, supply the prime from
the inherited parameters with the `inherited_prime` keyword. An elliptic
curve issuer key needs its order to check the signature length.

## Read extension fields within the budget

The extension reader returns a tuple of borrowed views. With no
extensions it returns an empty tuple. Here `2a03` is the content of the
object identifier. The following bytes `80 01 2a` encode tag `80`, a
length of one byte and value `2a`. Use the identifier to choose how to
interpret the field.

Even one extension contains several elements. Counting its template,
identifier and field already exceeds a limit of two. The resulting
`OverflowError` means the parser exhausted the budget. The earlier
`ValueError` means the certificate itself was incomplete. These readers
use the size, count and depth limits and charge zero work units.
