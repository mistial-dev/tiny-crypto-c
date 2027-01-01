<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Work with TWIC credentials in Python

A Transportation Worker Identification Credential (TWIC) can carry both
TWIC and PIV objects. Choose the validation profile from the application
and card operation. Keep the original encoded bytes until the signatures,
identifiers and object hashes have been checked.

Use the [full Python build](/python/api/) for these examples. Run the scripts
from the repository root with `"$LIB"` as the first argument. All fixtures
come from `tests/vectors/twic/synthetic/`. Their trust roots, keys and fixed
evaluation date belong to the tests.

## Choose a profile

| Reader task                    | Python selection                                                              | What it establishes                                                  |
| ------------------------------ | ----------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Inspect a signed TWIC CHUID    | `ChuidProfile.TWIC_SIGNED`                                                    | The signed fields and signature are available for verification.      |
| Inspect an unsigned TWIC CHUID | `footguns.unsigned_chuid`                                                     | Fields that nothing authenticates until you check their digest.      |
| Check slot 9E                  | `CardProfile.TWIC_LEGACY` or `TWIC_NEXGEN` with `CardKey.CARD_AUTHENTICATION` | The certificate meets the selected card authentication policy.       |
| Check slot 9A in a TWIC reader | `CardProfile.PIV`, `CardKey.PIV_AUTHENTICATION`, `twic_reader_policy=True`    | The PIV authentication certificate binds to the supplied CHUID GUID. |

Reading an unsigned CHUID on its own needs a library built with the
[`TC_FOOTGUN_UNSIGNED_CHUID` switch](/footguns-python/#unsigned-twic-chuid).
Leave it off unless your reader needs those fields, because anyone can write a
card with any FASC-N and GUID. The examples below use only the signed CHUID
and the authenticated Security Object.

The slot 9E TWIC profiles accept the PIV and TWIC identifier pairs specified
in TWIC Part 2 v5 section 6. For CMS signed attributes, choose
`CmsAttributeOids.PIV_TWIC` explicitly. The default
`ValidationCompatibility.STRICT` still governs encoding. Selecting the
TWIC identifiers leaves BER compatibility and CRL policy unchanged.

## Compare a NEXGEN UUID and FASC-N

Save this as `uuid_check.py`. The Appendix D example from TWIC Part 2 v5
encodes the agency, system and credential numbers as fourteen decimal digits.
The leading zero in the six-digit credential field matters.

```python
import sys
from tiny_crypto import Crypto, Fascn, TWIC_UUID_BYTES

crypto = Crypto(sys.argv[1])
identifier = bytes.fromhex("91be2094f6dc534980004090e49e505c")
number = crypto.twic_uuid_read(identifier)
if len(identifier) != TWIC_UUID_BYTES or f"{number:014d}" != "70991055048796":
    raise ValueError("Unexpected TWIC number")
if crypto.twic_uuid_write(number) != identifier:
    raise ValueError("UUID encoding changed")

fields = Fascn(7099, 1055, 48796, 0, 0, 0, 0, 0, 0)
fascn = crypto.fascn_write(fields)
if not crypto.twic_uuid_match(identifier, fascn):
    raise ValueError("Expected a matching credential number")
if crypto.twic_uuid_match(crypto.twic_uuid_write(number + 1), fascn):
    raise ValueError("Changed credential number accepted")
print("NEXGEN UUID verified")
```

`twic_uuid_write` accepts integers from 0 through 99,999,999,999,999 and
returns 16 bytes. `twic_uuid_match` accepts read-only fields borrowed from
a CHUID or certificate. A different number returns `False`. A malformed
UUID or FASC-N raises `ValueError`. The comparison covers three fields.
For a complete identifier comparison, check all 25 FASC-N bytes.

## Check both Legacy and NEXGEN test cards

Save this as `check_cards.py`. The program verifies the detached CHUID
signature, validates the slot 9E certificate and checks the signed Security
Object against the original CHUID payload. Each test chain uses its own
root, issuer and revocation lists.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import (
    CardKey, CardProfile, ChuidProfile, CmsAttributeOids,
    Crypto, ParseLimits, Trust,
)

crypto = Crypto(sys.argv[1])
fixtures = Path("tests/vectors/twic/synthetic")
at = datetime(2026, 1, 1, tzinfo=timezone.utc)
limits = ParseLimits(65536, 65536, 1000, 32, 1_000_000)


def check_card(directory, profile):
    def read(name):
        return (directory / name).read_bytes()

    root = read("root.der")
    signer = read("signer.der")
    trust = Trust(
        (root,), (signer, read("issuer.der"), root),
        (read("root-crl.der"), read("issuer-crl.der")),
    )
    policy = dict(trust=trust, at=at, attribute_oids=CmsAttributeOids.PIV_TWIC)
    encoded = read("signed-chuid.bin")
    chuid = crypto.chuid(encoded, ChuidProfile.TWIC_SIGNED)
    if chuid.signature is None:
        raise ValueError("Missing CHUID signature")
    crypto.validate_cms(
        bytes(chuid.signature), bytes.fromhex("6086480165030601"),
        detached=tuple(bytes(part) for part in chuid.signed_content), **policy,
    )

    card = crypto.validate_card_certificate(
        read("card.der"), trust, at, profile=profile,
        key_reference=CardKey.CARD_AUTHENTICATION,
    )
    crypto.fascn_read(bytes(chuid.fascn))
    if card.fascn is None or card.fascn != chuid.fascn:
        raise ValueError("Certificate and CHUID disagree")
    if profile == CardProfile.TWIC_NEXGEN:
        if not crypto.twic_uuid_match(chuid.card_uuid, card.fascn):
            raise ValueError("NEXGEN UUID mismatch")

    security = read("security.bin")
    cms = bytes(crypto.piv_security(security).cms)
    crypto.validate_cms(cms, bytes.fromhex("2b1b010101"), signer=signer, **policy)
    group = crypto.piv_security_group(security, 0x3000)
    content = crypto.cms_signed_data(cms, limits).content
    unsigned_group = crypto.piv_security_group(security, 0x3002)
    if group != 2 or unsigned_group is None or content is None:
        raise ValueError("Missing CHUID digest group")
    lds = crypto.lds_read(bytes(content), limits, content=True)

    # These fixtures use a 53 tag and a two-octet long-form length.
    if encoded[:2] != b"\x53\x82" or int.from_bytes(encoded[2:4], "big") != len(encoded) - 4:
        raise ValueError("Unexpected fixture wrapper")
    if crypto.lds_hash_check(bytes(lds.encoded), group, [encoded[4:]], limits) is not True:
        raise ValueError("CHUID hash absent or mismatched")

    # The Security Object authenticates the unsigned CHUID bytes.
    unsigned = read("unsigned-chuid.bin")
    if unsigned[:2] != bytes((0x53, len(unsigned) - 2)):
        raise ValueError("Unexpected fixture wrapper")
    if crypto.lds_hash_check(bytes(lds.encoded), unsigned_group, [unsigned[2:]], limits) is not True:
        raise ValueError("Unsigned CHUID hash absent or mismatched")


check_card(fixtures / "legacy", CardProfile.TWIC_LEGACY)
check_card(fixtures / "nexgen", CardProfile.TWIC_NEXGEN)
print("Both profiles passed the CHUID and certificate checks")
```

The CHUID signature covers the ordered `signed_content` parts. The Security
Object digest covers the complete CHUID value inside the `53` wrapper. These
are different byte sequences. The two fixtures both use group 2 for container
`0x3000`. The program also checks the unsigned CHUID in container `0x3002`
against its group, which authenticates those bytes through the signed
Security Object. Resolve the mapping from each card's Security Object and parse the
actual TLV length when processing another card.

`piv_security_group` returns `None` for a missing mapping. Require an
explicit `True` from `lds_hash_check` for each required group. For more on
group coverage, see the [LDS guide](/python/lds/).

## Apply the reader's decision policy

- For [slot 9A](/python/piv-card-check/), pass the authenticated card GUID
  and leave the trust purpose empty. Check which PIV objects the card returns.
  A card can advertise the application and leave its data objects empty.
- For [slot 9E](/python/credential-validation/), require separate live proof
  that the card holds the corresponding private key. The file replay checks
  retained data only.
- Check certificate revocation at a trusted current time with [CRLs](/python/x509-crl/)
  and, where applicable, [OCSP](/python/x509-ocsp/). `ValidationError.status`
  distinguishes revocation from missing evidence. A TWIC cancellation list
  match independently cancels the card.
- Before a CCL lookup, check publication freshness with
  `twic_ccl_is_fresh`. Pass the full authenticated binary FASC-N to
  `twic_ccl_contains`. A stale list, parse error or exhausted record budget
  leaves cancellation status unresolved.

## Read a TWIC privacy key

`twic_tpk_read_into` checks the C0 key, C1 algorithm and C2 key index and
writes 16 bytes into a caller-owned `bytearray`. Select the encoding that
matches the source. A failed read preserves the destination, which can still
hold a key from a previous read.

| `TwicTpkEncoding` | Input                                           |
| ----------------- | ----------------------------------------------- |
| `CARD`            | Complete binary `DFC101` container              |
| `BARCODE_HEX`     | ASCII hexadecimal ZTA field from the ZT subfile |
| `CONTENTS`        | C0/C1/C2 fields inside the card's `53` wrapper  |

Save this as `privacy_field.py`. The program constructs a synthetic ZTA
field from the NEXGEN test fixture and checks all three encodings. The
directory offset and field length apply to this test payload.

```python
import sys
from pathlib import Path
from tiny_crypto import Crypto, TWIC_TPK_BYTES, TwicTpkEncoding as Encoding

crypto = Crypto(sys.argv[1])
data = Path("tests/vectors/twic/synthetic/nexgen/tpk.bin").read_bytes()
if data[:2] != b"\x53\x18" or len(data) != 26:
    raise ValueError("Unexpected test key container")
contents = data[2:]
card = bytes.fromhex("dfc10118") + contents
payload = b"@\n\x1e\rANSI 999999100001ZT00310062ZTZTA" + card.hex().encode("ascii") + b"\r"
subfile = crypto.aamva_find_subfile(payload, b"ZT")
if subfile is None:
    raise ValueError("Missing ZT subfile")
field = crypto.aamva_find_field(subfile, b"ZTA")
if field is None or len(field) == 0:
    raise ValueError("Missing or empty ZTA field")

barcode = bytearray(field)
key = bytearray(TWIC_TPK_BYTES)
other = bytearray(TWIC_TPK_BYTES)
try:
    crypto.twic_tpk_read_into(barcode, Encoding.BARCODE_HEX, key)
    for value, encoding in [(card, Encoding.CARD), (contents, Encoding.CONTENTS)]:
        crypto.twic_tpk_read_into(value, encoding, other)
        if key != other:
            raise RuntimeError("Privacy keys differ")
    print("All three key encodings agree")
finally:
    key[:] = bytes(len(key))
    other[:] = bytes(len(other))
    barcode[:] = bytes(len(barcode))
```

The AAMVA reader returns a borrowed view. The example copies that view
into a mutable buffer for decoding. The original immutable test fixture
and barcode still hold the key. For live data, minimize the lifetime of
every copy and keep the entire barcode out of logs.

## Decrypt and re-encrypt a TWIC object

Pass only the encrypted `BC` value to `twic_object_decrypt_in_place`. It
checks PKCS#7 padding and returns the plaintext length. The remaining bytes
are zeroed. `twic_object_encrypt_in_place` accepts the plaintext length
and returns the encrypted length. Reserve 1 to 16 extra bytes for padding.
A block-aligned plaintext needs a full extra block.

Save this as `privacy_object.py`. Both synthetic fingerprint files use the
same wrapper lengths. This test checks those exact lengths before removing
them. A reader must parse the actual TLV lengths on the card.

```python
import sys
from pathlib import Path
from tiny_crypto import Crypto, TWIC_TPK_BYTES, TwicTpkEncoding

crypto = Crypto(sys.argv[1])
fixtures = Path("tests/vectors/twic/synthetic")

for profile in ("legacy", "nexgen"):
    base = fixtures / profile
    container = (base / "tpk.bin").read_bytes()
    record = (base / "fingerprint.bin").read_bytes()
    if len(container) != 26 or container[:2] != b"\x53\x18":
        raise ValueError("Unexpected TPK fixture")
    if len(record) != 1240 or record[:8] != bytes.fromhex("538204d4bc8204d0"):
        raise ValueError("Unexpected fingerprint fixture")
    key = bytearray(TWIC_TPK_BYTES)
    buffer = bytearray(record[8:])
    try:
        crypto.twic_tpk_read_into(container[2:], TwicTpkEncoding.CONTENTS, key)
        size = crypto.twic_object_decrypt_in_place(key, buffer)
        if size != 1229 or any(memoryview(buffer)[size:]):
            raise RuntimeError("Unexpected plaintext length or padding")
        written = crypto.twic_object_encrypt_in_place(key, buffer, size)
        if written != 1232 or buffer != record[8:]:
            raise RuntimeError("Encrypted object changed")
    finally:
        key[:] = bytes(len(key))
        buffer[:] = bytes(len(buffer))
    print(profile, "fingerprint round trip verified")
```

A successful decrypt confirms padding. Verify the object's signature,
signer path and binding to the credential before using any biometric
data. Enciphered printed information (`DFC109`) has no signature block.

## Handle privacy operation failures

Keep the key and object buffers disjoint and exclusive during each call.
For decryption, supply exactly the ciphertext, excluding spare capacity.
Argument errors raise `ValueError` before an object is changed. Invalid
padding or a cipher failure raises `RuntimeError` and clears the affected
region. Treat either outcome as rejection.

A malformed key container raises `ValueError`. A short key destination
raises `OverflowError`. A disabled operation or unsupported algorithm raises
`NotImplementedError`. The native build controls key parsing with
`TINY_CRYPTO_ENABLE_TWIC_TPK` and object protection with
`TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO`. See the [native guide](/c/twic-barcode/)
for the independent input and direction selectors.
