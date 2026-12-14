<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the content of a CMS message in Python

A Cryptographic Message Syntax (CMS) `SignedData` message can carry both
a document and a signer's description of it. In this example the document
is just three bytes, `abc`. The signer's attributes say what kind of data
to expect and give its SHA-256 digest. Change the last byte to `d` and
the comparison should fail.

The example uses a synthetic message with a one-byte placeholder signature.
A digest match tells you the document agrees with the attributes. Someone
could replace both. Verify the signature and establish trust in the signer
before accepting the document.

## Read the signer and check the attached content

The 176-byte sample contains the entire `ContentInfo` wrapper. This example
requires one signer, attached content of type `id-data` and SHA-256. The
expected type comes from those requirements. Its nine bytes encode the
identifier `1.2.840.113549.1.7.1` without the tag and length.

Use the [full Python build](/python/api/). Save this as `content.py` and
run `python content.py "$LIB"`.

```python
import sys
from tiny_crypto import (
    CmsAttributeEncoding, CmsAttributeOids, CmsOtherAttributes, Crypto,
    Digest, ParseLimits,
)

crypto = Crypto(sys.argv[1])
limits = ParseLimits(512, 512, 64, 16, 100_000)
expected = bytes.fromhex("2a864886f70d010701")
encoded = bytes.fromhex(
    "3081ad06092a864886f70d010702a0819f30819c020103310d300b0609608648"
    "016503040201301206092a864886f70d010701a0050403616263317430720201"
    "03800141300b0609608648016503040201a04b301806092a864886f70d010903"
    "310b06092a864886f70d010701302f06092a864886f70d01090431220420ba78"
    "16bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad300d"
    "06092a864886f70d0101010500040178"
)

message = crypto.cms_signed_data(encoded, limits)
if message.content is None or message.content_type != expected:
    raise ValueError("Expected attached id-data")
member, = crypto.cms_signers(bytes(message.signers), limits, max_signers=1)
signer = crypto.cms_signer_info(bytes(member.encoded), limits)
algorithm = crypto.cms_digest_algorithms_check(
    bytes(message.digest_algorithms), signer.digest_algorithm, limits
)
if algorithm != Digest.SHA256 or signer.signed_attributes is None:
    raise ValueError("Expected SHA-256 and signed attributes")
attributes = crypto.cms_signed_attributes(
    bytes(signer.signed_attributes), limits,
    encoding=CmsAttributeEncoding.DER, oids=CmsAttributeOids.CMS,
    other=CmsOtherAttributes.REJECT,
)

def matches(octets):
    digest = crypto.cms_content_digest(octets, algorithm, limits)
    return crypto.cms_content_digest_check(
        attributes, expected, algorithm, digest, limits.work
    )

if not matches(bytes(message.content)) or matches(b"\x04\x03abd"):
    raise ValueError("Unexpected digest comparison")
print("CMS: 1 signer, SHA-256 matches abc, changed content rejected")
```

Expect `CMS: 1 signer, SHA-256 matches abc, changed content rejected`.

## Follow the bytes through the checks

`cms_signers` returns a tuple. The one-element unpack requires a signer
and `max_signers=1` bounds storage. The returned views borrow immutable
bytes. Convert a view to `bytes` when passing it to a separate reader.
Here `cms_signer_info` shows how to read an isolated signer. You can use
`member` directly when you already have the parsed signer.

The limits apply to each call. A malformed encoding raises `ValueError`.
Exhausting a limit raises `OverflowError`. A completed comparison returns
a boolean.

The message lists its digest algorithms in a set. The signer also names
a digest algorithm. Check that the signer's choice appears in the set,
then require SHA-256 for this example. The membership check alone would
allow a different listed algorithm.

The attached value is `04 03 61 62 63`. The first byte identifies an
OCTET STRING and the second gives its length. Pass all five bytes to the
CMS digest helper. It hashes just `61 62 63`. The second pass supplies
`04 03 61 62 64` while keeping the original attributes. That comparison
must finish successfully and report a mismatch.

When signed attributes are present, the signature covers their encoded
set. The digest you just calculated covers the document. Keep the
original attribute bytes for the signature check. Re-encoding the
attributes could change what the verifier sees.

A detached message omits the OCTET STRING. An attached empty document
contains `04 00`. For detached input, obtain the original document from
its external source. See [signature and trust checks](/python/validation/).

## Validate a PIV Security Object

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
