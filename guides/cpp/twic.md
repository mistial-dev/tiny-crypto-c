<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# TWIC

Use the TWIC reader profile for the selected card application. Keep the signed
object bytes intact when interpreting Legacy and NEXGEN identifiers. The
[card inventory](/cpp/piv-card-check/) feeds the [credential checks](/cpp/credential-validation/).
Verify the signature on the Cardholder Unique Identifier (CHUID) and
validate its signer. Compare the identifiers and look up the complete
Federal Agency Smart Credential Number (FASC-N) in the current
authenticated cancellation list.

## Match a NEXGEN UUID

Enable `TC_ENABLE_TWIC_UUID`. A 16-byte UUID has a fixed ten-byte prefix.
The remaining 48 bits encode the 14 decimal digits of agency, system and
credential. Retain leading zeros when displaying the number. The other FASC-N
fields still matter for cancellation. This example uses a synthetic number.

```cpp
#include <tiny_crypto/twic.hpp>

int main(void)
{
    using namespace tiny_crypto;
    TC_FASCN fields{};
    fields.credential = 42;
    uint8_t uuid[TC_TWIC_UUID_BYTES];
    uint64_t number = 0;
    bool match = false;
    TC_bytes encoded = {uuid, sizeof uuid};
    if (twic::uuid_write(42, {uuid, sizeof uuid}) != TC_TLV_OK ||
        twic::uuid_read(encoded, number) != TC_TLV_OK || number != 42 ||
        twic::uuid_match(encoded, fields, match) != TC_TLV_OK || !match)
        return 1;
    ++fields.credential;
    return twic::uuid_match(encoded, fields, match) == TC_TLV_OK && !match ? 0 : 1;
}
```

On an invalid namespace, length or number, discard prior output. The final
call compares the UUID for credential 42 with fields for credential 43.
The comparison succeeds (`TC_TLV_OK`) and reports `match == false`.
The program exits with zero only if it detects that difference.

## Check a card offline

Follow the [SC QTL replay](/twic-replay/) to test object validation and
cancellation against the fixed inventories. Select compatibility rules at
the reader boundary. Keep test policy confined to the replay build.

## Read a privacy key and recover an object

Find subfile `"ZT"` with `aamva::find_subfile` and field `"ZTA"` with
`aamva::find_field`. Keep the barcode bytes stable until decoding finishes.
For a barcode pass `TC_TWIC_TPK_BARCODE_HEX` to `twic::read_key`. For a full
binary DFC101 container pass `TC_TWIC_TPK_CARD`. A GET DATA value containing
the C0/C1/C2 fields uses `TC_TWIC_TPK_CONTENTS`.

```cpp
#include <tiny_crypto/twic.hpp>

bool recover(tiny_crypto::bytes zta, tiny_crypto::buffer ciphertext, size_t& written)
{
    using namespace tiny_crypto;
    twic::privacy_key key{};
    if (twic::read_key(zta, TC_TWIC_TPK_BARCODE_HEX, key) != TC_TLV_OK)
        return false;
    const auto status = twic::decrypt(key, ciphertext, written);
    TC_secure_zero(&key, sizeof key);
    return status == TC_OK;
}
```

Pass exactly the ciphertext length, since decryption operates in place.
Verify the recovered object's signature before consuming its fields.
For encryption pass `twic::encrypt` the capacity and plaintext length
separately. Reserve a full padding block for aligned input. Wipe the barcode,
key and plaintext after use.
