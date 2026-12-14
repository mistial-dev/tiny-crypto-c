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
project. These features cover the fixed-width examples. For CBC alone,
keep `aes128-cbc-encrypt` and `aes128-cbc-decrypt`.

```sh
cargo new aes-record
cd aes-record
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features aes128-cbc-encrypt,aes128-cbc-decrypt,aes128-block-encrypt,aes128-block-decrypt,aes128-ctr,aes128-ofb
```

Each Rust block is a complete program. Save one at a time in `src/main.rs`.
Run the first three with `cargo run`. The key, IV, plaintext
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

    let mut whole = plaintext;
    key.cbc_encryptor(iv).encrypt_in_place(&mut whole)?;
    assert_eq!(whole, ciphertext);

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

## Check one AES block against the ECB vector

The first block of the NIST example also gives you a way to test the key
and byte order before adding an IV. In electronic codebook (ECB) mode,
each block depends only on the key and its own plaintext. Equal blocks
produce equal ciphertext, which exposes patterns in a longer record.

AES always processes 16-byte blocks. The suffix on `Aes128`, `Aes192` or
`Aes256` gives the key size in bits. The corresponding keys take 16, 24 or
32 bytes. This check uses the first AES-128 block from SP 800-38A F.1.1.
The call to `to_be_bytes` puts the leftmost pair of hex digits first.

```rust
use tiny_crypto_rust::{block::Aes128, Error};

fn main() -> Result<(), Error> {
    let bytes = 0x2b7e151628aed2a6abf7158809cf4f3c_u128.to_be_bytes();
    let key = Aes128::new(&bytes)?;
    let plain = 0x6bc1bee22e409f96e93d7e117393172a_u128.to_be_bytes();
    let mut block = plain;
    key.encrypt_block(&mut block)?;
    assert_eq!(block, 0x3ad77bb40d7a3660a89ecaf32466ef97_u128.to_be_bytes());
    key.decrypt_block(&mut block)?;
    assert_eq!(block, plain);
    println!("AES-128 block matches NIST F.1.1.");
    Ok(())
}
```

## Split CTR and OFB after seven bytes

Counter mode (CTR) and output feedback (OFB) produce 16 keystream bytes
at a time. After processing seven bytes, the session holds nine more for
the next call. In this example the sender makes two calls and the receiver
makes one. Both consume the same keystream in the same order.

The expected ciphertexts come from SP 800-38A F.5.1 for CTR and F.4.1
for OFB. Both start with the same plaintext used in the CBC example.

```rust
use tiny_crypto_rust::{modes::Aes128, Error};

fn main() -> Result<(), Error> {
    let key = Aes128::new(&0x2b7e151628aed2a6abf7158809cf4f3c_u128.to_be_bytes())?;
    let mut plain = [0; 32];
    plain[..16].copy_from_slice(&0x6bc1bee22e409f96e93d7e117393172a_u128.to_be_bytes());
    plain[16..].copy_from_slice(&0xae2d8a571e03ac9c9eb76fac45af8e51_u128.to_be_bytes());

    let counter = 0xf0f1f2f3f4f5f6f7f8f9fafbfcfdfeff_u128.to_be_bytes();
    let mut data = plain;
    let mut ctr = key.ctr(counter);
    ctr.apply_keystream(&mut data[..7])?;
    ctr.apply_keystream(&mut data[7..])?;
    assert_eq!(data[..16], 0x874d6191b620e3261bef6864990db6ce_u128.to_be_bytes());
    assert_eq!(data[16..], 0x9806f66b7970fdff8617187bb9fffdff_u128.to_be_bytes());
    key.ctr(counter).apply_keystream(&mut data)?;
    assert_eq!(data, plain);

    let iv = 0x000102030405060708090a0b0c0d0e0f_u128.to_be_bytes();
    let mut ofb = key.ofb(iv);
    ofb.apply_keystream(&mut data[..7])?;
    ofb.apply_keystream(&mut data[7..])?;
    assert_eq!(data[..16], 0x3b3fd92eb72dad20333449f8e83cfb4a_u128.to_be_bytes());
    assert_eq!(data[16..], 0x7789508d16918f03f53c52dac54ed825_u128.to_be_bytes());
    key.ofb(iv).apply_keystream(&mut data)?;
    assert_eq!(data, plain);

    let mut last = key.ctr([0xff; 16]);
    assert_eq!(last.apply_keystream(&mut data), Err(Error::Limit));
    assert_eq!(data, plain);
    last.apply_keystream(&mut data[..16])?;
    println!("CTR and OFB matched across the split.");
    Ok(())
}
```

CTR increments a 16-byte big-endian counter. The last test starts at its
maximum value, leaving one block available. Asking for two blocks fails
before changing the data or stream position. Reserve disjoint counter
ranges for every message under a key. For OFB, use a unique IV per key.

## Select a key width at run time

If a protocol selects a key size at run time, enable each permitted
combination of width and operation. In this example the device accepts
AES-192 for individual blocks and AES-256 for CBC. Save the following
as `crypto.toml` beside the application's `Cargo.toml`.

```toml
schema = 1
select = [
  "aes192-dynamic-block-encrypt", "aes192-dynamic-block-decrypt",
  "aes256-dynamic-cbc-encrypt", "aes256-dynamic-cbc-decrypt",
]
```

Replace `src/main.rs` with this program. Run it with
`TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run`. It checks the first
AES-192 block from SP 800-38A F.1.3 and the first two AES-256 CBC blocks
from F.2.5.

```rust
use tiny_crypto_rust::{aes_dynamic::Key, Error};

fn main() -> Result<(), Error> {
    let key = Key::new(&[
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
        0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
        0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
    ])?;
    assert_eq!(key.key_bits(), 192);
    let first = 0x6bc1bee22e409f96e93d7e117393172a_u128.to_be_bytes();
    let mut block = first;
    key.encrypt_block(&mut block)?;
    assert_eq!(block, 0xbd334f1d6e45f25ff712a214571fa5cc_u128.to_be_bytes());
    key.decrypt_block(&mut block)?;
    assert_eq!(block, first);

    let key = Key::new(&[
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    ])?;
    assert_eq!(key.key_bits(), 256);
    let initial = 0x000102030405060708090a0b0c0d0e0f_u128.to_be_bytes();
    let mut iv = initial;
    let mut plain = [0; 32];
    plain[..16].copy_from_slice(&first);
    plain[16..].copy_from_slice(&0xae2d8a571e03ac9c9eb76fac45af8e51_u128.to_be_bytes());
    let mut data = plain;
    key.encrypt_cbc_in_place(&mut iv, &mut data[..16])?;
    assert_eq!(iv, 0xf58c4c04d6e5f1ba779eabfb5f7bfbd6_u128.to_be_bytes());
    assert_eq!(data[..16], iv);
    key.encrypt_cbc_in_place(&mut iv, &mut data[16..])?;
    assert_eq!(iv, 0x9cfc4e967edb808d679f777bc6702c7d_u128.to_be_bytes());
    assert_eq!(data[16..], iv);

    iv = initial;
    key.decrypt_cbc_in_place(&mut iv, &mut data)?;
    assert_eq!(data, plain);
    println!("Dynamic AES-192 and AES-256 match NIST F.1.3 and F.2.5.");
    Ok(())
}
```

The dynamic CBC methods write the last ciphertext block back into `iv`.
Keep that value between chunks of one message. Restore the original IV
before decrypting the complete record. A key length other than 16, 24 or
32 bytes returns `Error::Argument`. A valid width excluded from the requested
operation returns `Error::Unsupported`.

## Use an installed shared library

The [standalone Rust client](/rust/operations/) uses
[`cipher::Cipher`](/rustdoc/tiny_crypto_host/).
Call `Cipher::new(Mode::AesCbc, Direction::Decrypt, &key_bytes)`, then
`set_iv(&iv)` once per record and `update(&mut data)` for each chunk.
The other modes are `AesEcb`, `AesCtr`, `AesOfb`, `AesDynamicBlock` and
`AesDynamicCbc`. ECB and dynamic block take one block per update and need
only the key. Use `Mode::workspace_size` with the direction and key length to
check availability before choosing a mode.
