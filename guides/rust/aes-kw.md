<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in Rust

Enable `aes128-kw-wrap`, `aes128-kw-unwrap`, `aes128-kwp-wrap` and `aes128-kwp-unwrap` on
[`tiny-crypto-rust`](/rust/#quick-start). `wrap_into` and `unwrap_into`
return the written prefix of the caller's buffer. Failed integrity checks
return `Error::Invalid`.

## Wrap and verify

Save this as `src/main.rs` in your application and run `cargo run`. The test
keys come from RFC 3394 section 4.1. The padded example uses the first 13 bytes
of the same public key data.

```rust
use tiny_crypto_rust::{keywrap::Aes128, Error};

fn main() -> Result<(), Error> {
    let kek = Aes128::new(core::array::from_fn(|i| i as u8));
    let key = 0x00112233445566778899aabbccddeeff_u128.to_be_bytes();
    let mut output = [0u8; 24];
    let wrapped = kek.wrap_into(&key, &mut output)?;
    let expected = [
        0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
        0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
        0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
    ];
    assert_eq!(wrapped, &expected);
    let mut recovered = [0u8; 16];
    assert_eq!(kek.unwrap_into(wrapped, &mut recovered)?, &key);
    wrapped[0] ^= 1;
    assert_eq!(kek.unwrap_into(wrapped, &mut recovered), Err(Error::Invalid));

    let short_key = &key[..13];
    let wrapped = kek.wrap_padded_into(short_key, &mut output)?;
    let expected = [
        0x4d, 0x59, 0x9c, 0xbe, 0x3a, 0xbe, 0x0c, 0x9f,
        0x59, 0xb9, 0x40, 0x77, 0xc7, 0x7d, 0x3d, 0x8b,
        0x0c, 0x86, 0x2b, 0xe0, 0xf7, 0xeb, 0x09, 0x3a,
    ];
    assert_eq!(wrapped, &expected);
    assert_eq!(kek.unwrap_padded_into(wrapped, &mut recovered)?, short_key);
    wrapped[0] ^= 1;
    assert_eq!(
        kek.unwrap_padded_into(wrapped, &mut recovered),
        Err(Error::Invalid)
    );
    Ok(())
}
```

KWP needs 16 bytes of working space to recover this 13-byte key. Use the slice
that `unwrap_padded_into` returns to read the verified key without the padding.
