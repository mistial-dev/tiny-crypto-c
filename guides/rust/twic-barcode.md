<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Select `aamva-subfile` and `aamva-field` to look up fields in a decoded ANSI AAMVA barcode. Pass the original ASCII payload unchanged. Removing delimiters shifts the subfiles away from the offsets stored in the directory. A TWIC Privacy Key occupies field `ZTA` of subfile `ZT`.

## Read the synthetic barcode

Replace `src/main.rs` in the `twic-check` project above and run `cargo run`. This example uses the same synthetic key bytes as the private-object example. It checks the successful read, an absent subfile and truncated input.

```rust
use tiny_crypto_rust::{
    credentials::{aamva, twic::PrivacyKey},
    Error,
};

fn main() -> Result<(), Error> {
    let payload = b"@\n\x1e\rANSI 999999100002ID00410003ZT00440063ID\rZT\n\
        ZTADCF10118C010000102030405060708090A0B0C0D0E0FC10108C20100\r";
    let subfile = aamva::find_subfile(payload, b"ZT")?.ok_or(Error::Invalid)?;
    let field = aamva::find_field(subfile, b"ZTA")?.ok_or(Error::Invalid)?;
    let key = PrivacyKey::from_barcode(field)?;
    assert_eq!(key.as_bytes(), &core::array::from_fn(|i| i as u8));
    assert_eq!(aamva::find_subfile(payload, b"DL")?, None);
    let truncated = &payload[..payload.len() - 1];
    assert_eq!(aamva::find_subfile(truncated, b"ZT"), Err(Error::Invalid));
    Ok(())
}
```

## Handle absent and malformed fields

`find_subfile` returns `Some(bytes)` for a complete subfile, including its designator and final carriage return. `find_field` returns `Some("")` for an empty field. Both readers return `None` when the identifier is absent. The example requires both fields and converts absence to `Error::Invalid`.

The barcode field uses the documented transposed `DCF101` prefix for this fixture. The binary card container uses `DFC101`. Pass the borrowed field directly to `PrivacyKey::from_barcode`. Clear the original source after the borrowed views expire.
