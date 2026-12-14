<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read PIV card objects and compare TWIC catalogs in Python

The Cardholder Unique Identifier (CHUID) carries a FASC-N, card UUID and
expiration date. This example constructs a synthetic PIV object with a
placeholder signature to test the parser.

Use the [full Python build](/python/api/). From the repository root, run
`python piv-card.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto import ChuidProfile, Crypto, Fascn

crypto = Crypto(sys.argv[1])
fascn = crypto.fascn_write(Fascn(1, 22, 333, 4, 5, 6, 7, 8, 9))
guid = bytes.fromhex("00000000000040008000000000000000")
body = (
    b"\x30\x19" + fascn + b"\x34\x10" + guid
    + b"\x35\x08" + b"20360229" + b"\x3e\x01x\xfe\x00"
)
wrapped = bytes((0x53, len(body))) + body
chuid = crypto.chuid(wrapped, ChuidProfile.PIV)
if chuid.fascn != fascn or chuid.card_uuid != guid:
    raise ValueError("Unexpected identifier")
print(bytes(chuid.expiration).decode("ascii"))
```

The program prints `20360229`, the expiration date in year-month-day
order. The parser extracts this field even with the placeholder signature.

## Keep the signed bytes

The default input includes the outer `53` data object. Pass `wrapped=False`
if your reader already removed that layer. The example's short-form length
fits this fixture. For longer values use the [TLV encoder](/python/tlv/).

The returned fields are views into the immutable input.
For a signed card, preserve the order of
`signed_content` and [validate the detached signature](/python/validation/)
before using the identifier.

## Look up a tag before interpreting a record

The **application** tells you which set of objects you are reading.
The **card profile** selects the rules for that application. For example,
the TWIC Legacy and NEXGEN catalogs both include the CHUID tag `5FC102`.
Only NEXGEN lists the optional personal information object `DFC001`.

A catalog describes what a card can contain. To find out which records
a particular card returned, inspect its data separately. For example,
a catalog entry can give you the container ID for a CHUID and its
minimum capacity in bytes. Only the encoded CHUID carries that card's
expiration date.

Run this as a second script with the same full Python build. It reads
three synthetic objects from memory.

```python
import sys
from tiny_crypto import CardProfile, Crypto, PivApplication, PivRequirement

crypto = Crypto(sys.argv[1])
piv = crypto.piv_catalog(PivApplication.PIV, CardProfile.PIV)
legacy = crypto.piv_catalog(PivApplication.TWIC, CardProfile.TWIC_LEGACY)
nexgen = crypto.piv_catalog(PivApplication.TWIC, CardProfile.TWIC_NEXGEN)

for catalog, count in ((piv, 36), (legacy, 5), (nexgen, 12)):
    if len(catalog) != count:
        raise ValueError(f"Unexpected catalog size for {catalog.profile.name}")
    by_container = {entry.container: entry for entry in catalog}
    chuid = catalog.find(bytes.fromhex("5FC102"))
    if chuid is None or chuid.container != 0x3000 or by_container[0x3000] != chuid:
        raise ValueError("CHUID tag and container disagree")

personal = bytes.fromhex("DFC001")
entry = nexgen.find(personal)
if legacy.find(personal) is not None or entry is None or entry.requirement != PivRequirement.OPTIONAL:
    raise ValueError("Unexpected TWIC personal information entry")

contents = bytes.fromhex("f000f100f200f300f400f50110f600f700fa00fb00fc00fd00fe00")
ccc = crypto.piv_ccc(contents, wrapped=False)
history = crypto.piv_key_history(bytes.fromhex("5308c10102c20100fe00"))
group = crypto.piv_bit_group(bytes.fromhex("7f6103020100"))
if ccc.data_model != 0x10 or group.fingers != 0:
    raise ValueError("Unexpected data model or template count")
if history.on_card != 2 or history.off_card != 0 or history.url is not None:
    raise ValueError("Unexpected key history")

try:
    crypto.piv_key_history(bytes.fromhex("5308c10102c20101fe00"))
except ValueError:
    pass
else:
    raise AssertionError("Accepted an off-card count without a URL")

print(f"{len(piv)} PIV, {len(legacy)} Legacy, {len(nexgen)} NEXGEN, {history.on_card} on card")
```

Expect `36 PIV, 5 Legacy, 12 NEXGEN, 2 on card`. Iterating a catalog
keeps the native table order. Use `catalog[0]` for the first entry or
`catalog.find(tag)` for an encoded tag. A missing tag returns `None`.
Check the application's profile if the catalog is empty. A build with
all catalog support disabled raises `NotImplementedError` on lookup.

### Read the three object formats

- The **Card Capability Container** starts directly at field `F0` here.
  Pass `wrapped=False` when the transport has removed the outer `53`
  [TLV](/python/tlv/). The field `F5 01 10` identifies data model `10`.
- **Key History** includes its `53` wrapper. `C1` and `C2` count retired
  key management keys whose certificates reside on and off the card,
  respectively. Changing `C2` from zero to one makes a certificate URL
  mandatory. Check the URL as untrusted input before using it.
- The **Biometric Information Template (BIT) group** uses its own `7F61`
  tag. `02 01 00` declares zero fingers. For a nonempty group,
  `group.templates` gives you the `7F60` values in card order.

These readers check the object structure. Preserve the original bytes
for [authentication](/python/validation/). You can pass `bytes` or a
contiguous view of immutable bytes. A view such as `element.value` from
the TLV reader needs a temporary copy for the native call. The returned
fields still refer to the original input. Keep the contents of objects
marked `entry.secret` out of logs.

## Identify the application in a Discovery Object

The Discovery Object starts with tag `7E`. Inside, tag `4F` carries the
application identifier (AID) and `5F 2F` carries two policy bytes. Keep
the whole object, including its outer tag and length, for
`piv_discovery`. The profile tells the reader which rules to apply.
The TWIC rules allow more than one application, so compare the returned
AID with the one you expect.

Save this standalone example as `discovery.py` and run
`python discovery.py "$LIB"`. Both inputs are synthetic. The PIV example
has policy bytes `60 20`. The first byte lists both PIV and global PINs.
The second marks the global PIN as preferred.

```python
import sys
from tiny_crypto import Crypto, PivObjectProfile, PivPinPreference, PivPinReference

crypto = Crypto(sys.argv[1])
piv = bytes.fromhex("7e124f0ba0000003080000100001005f2f026020")
twic = bytes.fromhex("7e124f0ba0000003672000000101035f2f020000")

first = crypto.piv_discovery(piv, PivObjectProfile.PIV)
second = crypto.piv_discovery(twic, PivObjectProfile.TWIC)
if first.aid != bytes.fromhex("a000000308000010000100"):
    raise ValueError("Unexpected PIV application")
if second.aid != bytes.fromhex("a000000367200000010103"):
    raise ValueError("Unexpected TWIC application")
if first.preference != PivPinPreference.GLOBAL or first.pin_reference != PivPinReference.GLOBAL:
    raise ValueError("Expected the global PIN preference")

try:
    crypto.piv_discovery(piv[:-1], PivObjectProfile.PIV)
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated Discovery Object")
print("Discovery: 2 application identifiers")
```

Expect `Discovery: 2 application identifiers`. The global reference has
numeric value zero. Compare it explicitly with `PivPinReference.GLOBAL`.
A build that omits reference selection returns `None` in that field.
Before relying on the policy, verify the object's integrity through the
Security Object or [secure messaging](/python/piv-sm/).

## Compare printed and signed expiration dates

These records show the same date in three formats. PIV uses
`2026SEP10`, TWIC uses `10SEP2026`, and the CHUID uses `20260910`.
Both printed readers return a Python `date` and keep the original
`expiration_text` as a view. The PIV fixture includes the outer `53`
container. The [TWIC](/python/twic/) fixture contains the already
decrypted fields, so pass `wrapped=False`.

Save this example as `printed.py` and run `python printed.py "$LIB"`.
The CHUID date here is a test value. Before using this check for a
credential, authenticate the CHUID and verify the Printed Information
object against its signed Security Object.

```python
import sys
from datetime import date, datetime, timedelta, timezone
from tiny_crypto import Crypto, PivObjectProfile

crypto = Crypto(sys.argv[1])
piv = bytes.fromhex(
    "532901045445535402000409323032365345503130050131"
    "060f313233343536373839303132333435fe00"
)
twic = bytes.fromhex(
    "0104544553540200040931305345503230323605083132333435363738"
    "0608373039393132333407000800"
)
first = crypto.piv_printed(piv, PivObjectProfile.PIV)
second = crypto.piv_printed(twic, PivObjectProfile.TWIC, wrapped=False)
if first.organization_1 is not None or second.organization_1 != b"":
    raise ValueError("Expected an absent PIV line and an empty TWIC line")

last = datetime(2026, 9, 10, 23, 59, 59, tzinfo=timezone.utc)
midnight = last + timedelta(seconds=1)
chuid_date = b"20260910"
for record in (first, second):
    if record.name != b"TEST" or record.employee_affiliation != b"":
        raise ValueError("Unexpected printed fields")
    if record.expiration != date(2026, 9, 10):
        raise ValueError("Unexpected printed date")
    if not crypto.piv_printed_expiration_check(record.expiration, chuid_date, last):
        raise ValueError("Rejected the final second of the expiration date")
    if crypto.piv_printed_expiration_check(record.expiration, chuid_date, midnight):
        raise ValueError("Accepted an expired date")
    if crypto.piv_printed_expiration_check(record.expiration, b"20260911", last):
        raise ValueError("Accepted a different CHUID date")

try:
    crypto.piv_printed(twic, PivObjectProfile.PIV, wrapped=False)
except ValueError:
    pass
else:
    raise ValueError("Accepted TWIC contents under PIV rules")
print(f"Printed: {first.expiration}, valid through 23:59:59 UTC")
```

Expect `Printed: 2026-09-10, valid through 23:59:59 UTC`. The date
comparison returns `False` for a mismatch or an expired date. A malformed
date raises `ValueError`. Supply a timezone-aware `datetime` with whole
seconds. The binding converts it to UTC before comparing the dates.

The two organization lines illustrate a separate distinction. A missing
line gives `None`. A present line with zero characters gives an empty
view. Test for `None` when the presence of a field matters.

## Read a fingerprint template and two facial records

A PIV biometric object puts the header, record and signature together in
the field tagged `BC`. Pass the value of that field to `piv_cbeff`. The
first 88 bytes describe the record. Here the template adds 44 bytes, so
the signature covers 132 bytes. Keep `signed_content` intact for a
separate signature check.

Read the header before choosing a record reader. This example expects an
unencrypted fingerprint template. Its two views describe fingers on a
256 by 256 pixel grid. The two facial records are separate inputs. The
first contains a Full Frontal image and the second uses the TWIC Basic
format. Select the profile from the source of the record. A rejected PIV
record should stay rejected.

All three inputs are synthetic. The signature contains two dummy bytes
and the image data consists of JPEG markers. These checks exercise record
structure only. Keep biometric data and card identifiers out of logs.

Save this as `biometric.py` and run `python biometric.py "$LIB"`.

```python
import sys
from tiny_crypto import Crypto, PivCbeffFormat, PivObjectProfile

crypto = Crypto(sys.argv[1])
bc = bytes.fromhex(
    "030d0000002c0002001b02011418021d0c1e005a1418021d0c1e005a1418021d"
    "0c1e005a00000880fe5445535400000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000464d520020323000"
    "002c0001000280010100010000c500c5020002006401400a00145a5000000702"
    "640000007878"
)
frontal = bytes.fromhex(
    "4641430030313000000000320001000000240000000000000000000100000000"
    "0000010001a50258010200000000ffd8ffd9"
)
basic = bytes.fromhex(
    "4641430030313000000000320001000000240000000000000000000000000000"
    "0000000001120258010200000000ffd8ffd9"
)

parts = crypto.piv_cbeff(bc)
if len(parts.signed_content) != 132 or len(parts.signature) != 2:
    raise ValueError("Unexpected signature boundary")
info = crypto.piv_cbeff_metadata(bc)
if info.creator != b"TEST" or info.quality != -2:
    raise ValueError("Unexpected test header")
kind = crypto.piv_cbeff_format(
    info.format_owner, info.format_type, info.biometric_type, info.data_type
)
if info.encrypted or kind != PivCbeffFormat.FINGERPRINT_TEMPLATE:
    raise ValueError("Expected a clear fingerprint template")
template = crypto.piv_fingerprint(parts.record)
if (template.view_count, template.width, template.height) != (2, 256, 256):
    raise ValueError("Unexpected template dimensions")

def image_width(data, profile):
    face = crypto.piv_face(data, profile)
    if face.image_count != 1:
        raise ValueError("Expected one image")
    return face.image(0).width

first = image_width(frontal, PivObjectProfile.PIV)
second = image_width(basic, PivObjectProfile.TWIC)
if (first, second) != (421, 274):
    raise ValueError("Unexpected image widths")

try:
    crypto.piv_face(basic, PivObjectProfile.PIV)
except ValueError:
    pass
else:
    raise ValueError("Accepted a Basic image under PIV rules")

try:
    crypto.piv_cbeff(bc[:-1])
except ValueError:
    pass
else:
    raise ValueError("Accepted a truncated signature")

print(f"Biometric records: {template.view_count} views, widths {first} and {second}")
```

Expect `Biometric records: 2 views, widths 421 and 274`. The PIV reader
requires a Full Frontal image at least 421 pixels wide. The TWIC profile
accepts the narrower Basic image. Calling `face.image(0)` checks the
record again and returns the first image. An index outside the record
raises `IndexError`.

The record, signature and image views borrow the original bytes. Even a
small view keeps the whole input alive. Retain just the counts and
dimensions when those are all you need.

## Identify a certificate policy or signed attribute

An object identifier (OID) tells a reader what a field represents. The
same reader may handle several kinds of credentials. Choose the profile
from the credential requirements before looking up an OID. Here the CIV
profile recognizes the CertiPath content-signing policy. The federal PIV
profile treats that same identifier as unknown.

Save this as `identifiers.py` and run `python identifiers.py "$LIB"`.

```python
import sys
from tiny_crypto import Crypto, PivOid, PivOidProfile

crypto = Crypto(sys.argv[1])
policy = crypto.piv_civ_content_signing_policy()
if crypto.piv_oid_identify(policy, PivOidProfile.CIV) != PivOid.POLICY_CONTENT_SIGNING:
    raise ValueError("Expected the CIV content-signing policy")
if crypto.piv_oid_identify(policy, PivOidProfile.ONLY) != PivOid.UNKNOWN:
    raise ValueError("Unexpected CIV policy under federal PIV rules")

wrapped = bytes.fromhex("06086086480165030606")
contents = crypto.der_oid(wrapped)
if crypto.piv_oid_identify(contents, PivOidProfile.ONLY) != PivOid.FASCN:
    raise ValueError("Expected the PIV FASC-N attribute")
if crypto.piv_oid_identify(wrapped, PivOidProfile.ONLY) != PivOid.UNKNOWN:
    raise ValueError("Expected OID contents without the wrapper")

print("OID: CIV content signing, PIV FASC-N, wrapped input unknown")
```

Expect `OID: CIV content signing, PIV FASC-N, wrapped input unknown`.

In the second example, `06` is the DER tag for an OID and `08` says that
eight bytes follow. Only those eight bytes, `60 86 48 01 65 03 06 06`,
identify the FASC-N signed attribute. The [DER reader](/python/der/)
returns a view of the contents and handles longer length encodings too.

`UNKNOWN` also covers malformed or unregistered contents. A build that
omits the classifier or the selected TWIC namespace raises
`NotImplementedError`.

`PivOid.POLICY_CONTENT_SIGNING` identifies a certificate policy.
`PivOid.CONTENT_SIGNING` identifies an extended key usage. Keep the
original bytes for signature and policy checks. An identifier's role
alone cannot establish trust in the signer. See [CMS signature and
trust checks](/python/cms/).

## Read a certificate slot and decompress a TWIC certificate

Both containers below start with tag `53`. Inside, tag `70` holds the
certificate bytes and tag `71` tells you whether they use GZIP. The first
container stores a plain value. The second compresses the same five bytes.
They encode a DER sequence containing the integer 5, a tiny stand-in for
a certificate that makes it easy to check the output by hand.

Save this as `certificate.py` and run `python certificate.py "$LIB"`.

```python
import sys
from tiny_crypto import (
    Crypto, GzipBudget, PivCertificateCompression, PivCertificateProfile,
)

crypto = Crypto(sys.argv[1])
slot = bytes.fromhex("530f70053003020105710100720142fe00")
twic = bytes.fromhex("531e70191f8b08000000000002ff33606662640500d5f1431f05000000710101")
expected = bytes.fromhex("3003020105")

plain = crypto.piv_certificate(
    slot, PivCertificateProfile.SLOT, max_certificate_bytes=1856
)
if plain.compression != PivCertificateCompression.PLAIN or plain.certificate != expected:
    raise ValueError("Unexpected certificate in the slot")
if plain.mscuid != bytes.fromhex("42") or plain.intermediate_cvc is not None:
    raise ValueError("Unexpected slot metadata")

output = bytearray(5)
work = GzipBudget(100_000)
decoded = crypto.piv_certificate_decode_into(
    twic, PivCertificateProfile.TWIC, output, work,
    max_certificate_bytes=1856,
)
if decoded.compression != PivCertificateCompression.GZIP:
    raise ValueError("Expected a compressed TWIC certificate")
if decoded.certificate != plain.certificate or decoded.certificate != output:
    raise ValueError("Decoded bytes differ from the slot")
if decoded.mscuid is not None or decoded.intermediate_cvc is not None:
    raise ValueError("Unexpected TWIC metadata")

try:
    crypto.piv_certificate_decode_into(
        twic, PivCertificateProfile.TWIC, bytearray(4), GzipBudget(100_000),
        max_certificate_bytes=1856,
    )
except OverflowError:
    pass
else:
    raise ValueError("Accepted a short output buffer")

print(f"Certificate: slot and TWIC agree, {len(decoded.certificate)} DER bytes")
```

Expect `Certificate: slot and TWIC agree, 5 DER bytes`.

`max_certificate_bytes` limits the stored value of tag `70`. Its default
is 1,856 bytes. Here the compressed value occupies 25 bytes. The size of
`output` independently limits the decoded result. The fifth byte cannot
fit in the four-byte buffer, so the last call raises `OverflowError`.
The same exception can signal an exhausted `GzipBudget`. Inspect
`work.remaining` after the first decode to see the unused allowance.

`piv_certificate` returns the stored bytes as a view into the container.
`piv_certificate_decode_into` checks that the result is one DER sequence.
For plain values it borrows the input and leaves the buffer untouched.
For GZIP it returns a read-only view of the buffer. Keep that buffer
unchanged until you finish with the view. To reuse the buffer sooner,
save a copy with `bytes(decoded.certificate)`. The compression field
still describes the original container.

Use `SLOT` for a regular certificate slot, `TWIC` for the TWIC object
and `SM_SIGNER` for a secure messaging signer. The optional `mscuid`
value sits outside the signed certificate. The optional `intermediate_cvc`
includes the entire `7F21` field. Both views borrow the container.
A real certificate still needs [X.509 validation](/python/validation/).
