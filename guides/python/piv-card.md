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
