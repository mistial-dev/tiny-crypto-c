<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Choose `piv-object-discovery` or `twic-object-discovery` to interpret a Discovery Object already read from the card. Keep the selected application and the expected card profile explicit.

## Read the Discovery Object

```rust
let discovery = tiny_crypto_rust::piv::objects::Discovery::read(encoded, profile)?;
```

Check the returned application identifier (AID) against the application you selected before interpreting its PIN policy. For PIN reference selection from authenticated data, add `piv-object-discovery-pin-reference`. Use [card validation](/rust/piv-card-check/) to authenticate the card.

## Read from a live card

Build a link with your `Transport`, `LinkWorkspace`, command scratch and a transmission budget. Select `piv-select` and `piv-get-data` or their TWIC counterparts. Supply separate response storage for data that must survive a later command.

A `CardError::Status` carries a response from the card. A transport error can leave command delivery uncertain. Preserve that distinction before deciding whether another exchange is safe. Dropping the link clears its command scratch.
