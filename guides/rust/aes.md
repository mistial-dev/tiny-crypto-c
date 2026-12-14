<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES in Rust

Suppose a device sends a 32-byte AES-CBC record in two reads. You have the
key and the initialization vector (IV). The first 16 bytes decrypt correctly,
but the next 16 look wrong. Check where you create the decryptor. CBC uses the
IV for the first block and the preceding ciphertext for every subsequent
block. Keep one decryptor for the whole record.

For new protocols, use [authenticated encryption](/rust/aead/). When an
existing protocol uses CBC with a [message authentication code](/rust/mac/),
verify the tag over the prescribed fields, including the IV and ciphertext,
before decrypting. These examples use public test data.

## Run the two-block check

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project. The two Cargo features select the key width, mode and directions.

```sh
cargo new aes-record
cd aes-record
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features aes128-cbc-encrypt,aes128-cbc-decrypt
```

Save the program in `src/main.rs` and run `cargo run`. The key, IV, plaintext
and expected ciphertext come from the first two blocks of
[NIST SP 800-38A, sections F.2.1 and F.2.2](https://doi.org/10.6028/NIST.SP.800-38A).
Checking against the published ciphertext catches mistakes that can survive
a round trip, such as using the same wrong IV in both directions.

```rust
use tiny_crypto_rust::{modes::Aes128, Error};

fn main() -> Result<(), Error> {
    let key = Aes128::new(&[
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    ])?;
    let iv = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    let plaintext = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    ];
    let ciphertext = [
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
        0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
    ];

    let mut data = plaintext;
    let mut writer = key.cbc_encryptor(iv);
    assert_eq!(writer.encrypt_in_place(&mut data[..15]), Err(Error::Argument));
    assert_eq!(data, plaintext);

    writer.encrypt_in_place(&mut data[..16])?;
    writer.encrypt_in_place(&mut data[16..])?;
    assert_eq!(data, ciphertext);

    let mut reader = key.cbc_decryptor(iv);
    reader.decrypt_in_place(&mut data[..16])?;
    reader.decrypt_in_place(&mut data[16..])?;
    assert_eq!(data, plaintext);

    // Read the same record again from its beginning.
    let mut replay = ciphertext;
    key.cbc_decryptor(iv).decrypt_in_place(&mut replay)?;
    assert_eq!(replay, plaintext);
    println!("Both AES-CBC blocks match NIST F.2.");
    Ok(())
}
```

## Handle partial reads and new records

The first call deliberately submits 15 bytes. The library rejects the short
block and leaves the buffer and chaining value intact. If a read gives you
19 bytes, process 16 and save the last three until you have 13 more. At the
end of a record, apply the protocol's padding rules. A partial ciphertext
block at that point indicates a framing error.

A new session borrows the prepared key. For each new CBC encryption, supply
a fresh, unpredictable 16-byte IV. Save it with that record so the receiver
can start at the same point. Dropping a session clears its chaining state.
Dropping the key clears its expanded schedule. Your own key bytes and
plaintext buffers remain yours to clear.

## Choose the operation and key width

AES always processes 16-byte blocks. Use `Aes128` with a 16-byte key,
`Aes192` with 24 bytes or `Aes256` with 32 bytes. Match the Cargo prefix
to the key type, for example `aes256-cbc-decrypt` and `modes::Aes256`.

| Task | AES-128 features | Call |
| --- | --- | --- |
| Transform one independent block | `aes128-block-encrypt`, `aes128-block-decrypt` | Prepare `block::Aes128`, then call `encrypt_block` or `decrypt_block` on `&mut [u8; 16]`. |
| Apply a counter stream | `aes128-ctr` | Start with `key.ctr(counter)` and call `apply_keystream` on each mutable slice. |
| Apply output feedback | `aes128-ofb` | Start with `key.ofb(iv)` and call `apply_keystream` on each mutable slice. |

For CTR and OFB use the `modes` key type. Both directions use the same call,
and the session keeps unused bytes across reads. Give each OFB message a
unique IV per key. For CTR, reserve disjoint ranges of 16-byte big-endian
counters. If a request would exhaust the range of representable counters,
`Error::Limit` leaves the data and stream unchanged.

## Select a key width at run time

If the protocol negotiates AES-128 or AES-256, you can enable both in
`crypto.toml` next to the application's `Cargo.toml`. The following selection
allows CBC decryption for those two widths.

```toml
schema = 1
select = ["aes128-dynamic-cbc-decrypt", "aes256-dynamic-cbc-decrypt"]
```

Build with `TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo build`. Pass the
received key slice to `tiny_crypto_rust::aes_dynamic::Key::new` and call
`decrypt_cbc_in_place(&mut iv, &mut data)`. The mutable IV holds the final
ciphertext block after each call. Save the original IV separately to reread
the record. An excluded width returns `Error::Unsupported`. Use
`dynamic-cbc-encrypt` for encryption or `dynamic-block-encrypt` and
`dynamic-block-decrypt` for individual blocks with the same width prefixes.

## Use an installed shared library

The [standalone Rust client](/rust/operations/) uses
[`cipher::Cipher`](/rustdoc/tiny_crypto_host/).
Call `Cipher::new(Mode::AesCbc, Direction::Decrypt, &key_bytes)`, then
`set_iv(&iv)` once per record and `update(&mut data)` for each chunk.
The other modes are `AesEcb`, `AesCtr`, `AesOfb`, `AesDynamicBlock` and
`AesDynamicCbc`. ECB and dynamic block take one block per update and need
only the key. Use `Mode::workspace_size` with the direction and key length to
check availability before choosing a mode.
