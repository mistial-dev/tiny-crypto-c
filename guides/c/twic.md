<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# TWIC

A Transportation Worker Identification Credential (TWIC) can present different objects through
the TWIC and PIV applications. Record which application supplied each object when you read it.

Use the TWIC reader profile for the selected card application. Keep the signed
object bytes intact when interpreting Legacy and NEXGEN identifiers. The
[card inventory](/c/piv-card-check/) feeds the [credential checks](/c/credential-validation/).
Check the signed CHUID and its signer, then compare the card identifiers and
look up the full FASC-N in the current authenticated cancellation list.

## Match a NEXGEN UUID

Enable `TC_ENABLE_TWIC_UUID`. A 16-byte UUID has a fixed ten-byte prefix.
The remaining 48 bits encode the 14 decimal digits of agency, system and
credential. Retain leading zeros when displaying the number. The other FASC-N
fields still matter for cancellation. This example uses a synthetic number.

```c
#include <tiny_crypto/twic_uuid.h>

int main(void)
{
    TC_FASCN fields = {0};
    fields.credential = 42;
    uint8_t uuid[TC_TWIC_UUID_BYTES];
    uint64_t number = 0;
    int match = 0;
    TC_bytes encoded = {uuid, sizeof uuid};
    if (TC_TWIC_uuid_write(42, (TC_buffer){uuid, sizeof uuid}) != TC_TLV_OK ||
        TC_TWIC_uuid_read(encoded, &number) != TC_TLV_OK || number != 42 ||
        TC_TWIC_uuid_match(encoded, &fields, &match) != TC_TLV_OK || !match)
        return 1;
    ++fields.credential;
    return TC_TWIC_uuid_match(encoded, &fields, &match) == TC_TLV_OK && !match ? 0 : 1;
}
```

On an invalid namespace, length or number, discard prior output. A successful
comparison can report a mismatch. Inspect both the status and match flag.

## Check a card offline

Follow the [SC QTL replay](/twic-replay/) to test object validation and
cancellation against the fixed inventories. Select compatibility rules at
the reader boundary. Keep test policy confined to the replay build.
