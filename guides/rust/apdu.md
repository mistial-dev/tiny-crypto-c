<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A card's response APDU contains data followed by a two-byte status word. Pass the complete response to `apdu::Response::parse`. Select `apdu-response` in the [application manifest](/rust-reference/#application-builds).

## Split data from status

Here `42` is the data and `90 00` signals normal completion. A card can also return just a status word. Even when parsing succeeds, check that status before using the data.

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let encoded = &[0x42, 0x90, 0x00];
    let response = tiny_crypto_rust::apdu::Response::parse(encoded)?;
    assert_eq!(response.data(), &[0x42]);
    assert_eq!(response.status().to_bytes(), [0x90, 0x00]);
    Ok(())
}
```

`response.data()` borrows the transport buffer. Finish reading it or copy the required bytes before issuing another command into that buffer. Select `apdu-status` for `StatusWord::classify`.

## Bound an exchange

For a multi-command exchange, select `apdu-channel` and implement `Transport`. Supply a temporary buffer for the command and a separate buffer for the response. The channel counts each GET RESPONSE against the transmission budget and clears its command scratch on drop. Use extended lengths only when the card supports them.
