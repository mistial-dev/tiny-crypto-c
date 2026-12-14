<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `hash::Md5` for a legacy checksum supplied with an existing file format. Authenticate the download independently. For new signed data, follow the digest requirements of your signature scheme.

## Check a known digest

Select `md5-oneshot` in the [application manifest](/rust-reference/#application-builds). Pass the original bytes, preserving line endings and any trailing newline.

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let data = b"abc";
    let checksum = tiny_crypto_rust::hash::Md5::digest(data)?;
    assert_eq!(checksum, 0x900150983cd24fb0d6963f7d28e17f72_u128.to_be_bytes());
    Ok(())
}
```

The assertion compares 16 bytes. If your reference checksum contains 32 hexadecimal characters, decode each pair into one byte before comparing it with `checksum`.

## Process a file in chunks

Select `md5-stream` for a bounded input buffer. Create `Md5::new()?` once, pass the bytes actually read to each `update`, then call `finalize()?` at end of file. Finalization consumes the state and returns a 16-byte array. Propagate read failures before comparing a partial digest with a published value.
