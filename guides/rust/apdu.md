<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `apdu::Response::parse` when a transport gives you the raw response bytes, including the last two status bytes. Select `apdu-response` in the [application manifest](/rust-reference/#application-builds).

## Split data from status

This response contains one data byte followed by the status word `9000`. A successful parse means that the bytes could be split. Interpret the status according to the command you sent.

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

For a multi-command exchange, select `apdu-channel` and implement `Transport`. Supply command scratch separately from the response buffer. The channel counts each GET RESPONSE against the transmission budget and clears its command scratch on drop. Use extended lengths only when the card supports them.
