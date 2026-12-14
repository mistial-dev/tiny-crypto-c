<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Select `fascn-read` in the [application manifest](/rust-reference/#application-builds). Pass the 25 encoded bytes of the Federal Agency Smart Credential Number (FASC-N) field, excluding the surrounding CHUID tag and length.

## Decode the fields

```rust
let fields = tiny_crypto_rust::credentials::fascn::Fascn::decode(encoded)?;
let card_number = (fields.agency, fields.system, fields.credential);
```

`Fascn::decode` checks digits, parity, separators and checksum. It returns numeric fields by value. When displaying the tuple, pad the agency and system to four decimal digits each and the credential number to six. For example, a numeric credential number of `48796` displays as `048796`. Keep all 25 original bytes for a [TWIC cancellation lookup](/rust/twic-ccl/).

## Compare identifiers

Select `fascn-write` to encode a full `Fascn` with the required decimal widths, parity and checksum. For the three corresponding fields in a TWIC NEXGEN UUID, use `twic-uuid-match`. Verify the signed object carrying the identifier before using it in an access decision.
