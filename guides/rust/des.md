<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# DES and Triple DES in Rust

Use DES and Triple DES (TDEA or 3DES) to read legacy records and reproduce
their test vectors. [NIST withdrew its TDEA recommendation in 2024](https://csrc.nist.gov/pubs/sp/800/67/r2/final).
Choose [authenticated encryption](/rust/aead/) for new records.

Start by checking the key length and mode in the format specification.
Single DES and both TDEA variants use 8-byte blocks. A 24-byte key selects
three-key TDEA. A 24-byte ciphertext could have come from any of the three.

## Check one DES block and a two-block TDEA record

Create a sibling project from the directory containing your `tiny-crypto-c`
checkout. The example enables the four operations used by the tests.

```sh
cargo new legacy-record
cd legacy-record
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features des-block-encrypt,des-block-decrypt,tdea3-cbc-encrypt,tdea3-cbc-decrypt
```

Save the program in `src/main.rs` and run `cargo run`. All keys and IVs here
are public test values. The first test encrypts one DES block in electronic
codebook (ECB) mode. The second checks cipher block chaining (CBC) against
a known ciphertext, then reads the record back in two pieces.

```rust
use tiny_crypto_rust::des::{Des, Tdea3Key};
use tiny_crypto_rust::Error;

fn check_des_block() -> Result<(), Error> {
    let key = Des::new(&0x133457799bbcdff1_u64.to_be_bytes())?;
    let plaintext = 0x0123456789abcdef_u64.to_be_bytes();
    let mut block = plaintext;
    key.encrypt_block(&mut block)?;
    assert_eq!(block, 0x85e813540f0ab405_u64.to_be_bytes());
    key.decrypt_block(&mut block)?;
    assert_eq!(block, plaintext);
    Ok(())
}

fn check_tdea_record() -> Result<(), Error> {
    let key = Tdea3Key::new(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ])?;
    let iv = 0x1234567890abcdef_u64.to_be_bytes();
    let plaintext = *b"Now is the time ";
    let mut data = plaintext;
    key.cbc_encryptor(iv).process_in_place(&mut data)?;
    assert_eq!(data, [
        0xf3, 0xc0, 0xff, 0x02, 0x6c, 0x02, 0x30, 0x89,
        0x65, 0x6f, 0xbb, 0x16, 0x9d, 0xef, 0x7e, 0xdb,
    ]);

    let ciphertext = data;
    let mut reader = key.cbc_decryptor(iv);
    assert_eq!(reader.process_in_place(&mut data[..7]), Err(Error::Argument));
    assert_eq!(data, ciphertext);
    reader.process_in_place(&mut data[..8])?;
    reader.process_in_place(&mut data[8..])?;
    assert_eq!(data, plaintext);

    let mut replay = ciphertext;
    key.cbc_decryptor(iv).process_in_place(&mut replay)?;
    assert_eq!(replay, plaintext);
    Ok(())
}

fn main() -> Result<(), Error> {
    check_des_block()?;
    check_tdea_record()?;
    println!("DES block and TDEA record match.");
    Ok(())
}
```

The space after `time` is byte 16. Removing it leaves a partial block.
CBC returns `Error::Argument` for a short block, preserving the bytes and
the session. Buffer partial reads until you have a multiple of eight bytes.
Follow the format's padding rules at the end of the record.

The IV starts the first block. The first ciphertext block then supplies
the chaining value for the second. If the second block alone comes out
wrong, check whether you created a new decryptor in the read loop. To
reread a record, create a new session with its original IV. Sessions borrow
the prepared key. Dropping a session clears its state, and dropping the
key clears its schedule.

## Match the legacy format

For records with a [message authentication code](/rust/mac/), follow the
format's verification rules before acting on the contents. A successful
block operation alone says nothing about who wrote the record.

| Key type in `tiny_crypto_rust::des` | Bytes in wire order | Feature prefix |
| --- | --- | --- |
| `Des` | 8 | `des` |
| `Tdea2Key` | 16, K1 then K2, with K1 reused as K3 | `tdea2` |
| `Tdea3Key` | 24, K1 then K2 then K3 | `tdea3` |

Append `-block-encrypt`, `-block-decrypt`, `-cbc-encrypt` or `-cbc-decrypt`
to that prefix. For example, select `tdea2-cbc-decrypt` and call
`Tdea2Key::new(&key_bytes)?.cbc_decryptor(iv)` to read two-key CBC records.
If the format selects a key size at run time, match its declared algorithm
to the corresponding fixed-size array before constructing the key.

For counter mode, select a feature such as `tdea3-ctr` and start with
`key.ctr(counter)`. Output feedback uses `tdea3-ofb` and `key.ofb(iv)`.
Call `apply_in_place` on each byte slice in either direction. Both sessions
retain unused keystream bytes. CTR uses an 8-byte big-endian counter and
returns `Error::Limit` before a request would wrap the counter.

## Read feedback modes and inverse CBC

Some older protocols specify a feedback size in bits or reverse the DES
primitive used inside CBC. Select these operations in `crypto.toml` beside
`Cargo.toml`. This example enables three-key decryption for each case.

```toml
schema = 1
select = [
  "tdea3-cfb1-decrypt", "tdea3-cfb8-decrypt", "tdea3-cfb64-decrypt",
  "tdea3-cbc-decrypt-inverse",
]
```

Build with `TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo build`.
Each constructor below takes the record's 8-byte IV.

| Mode | Start the reader | Pass each chunk |
| --- | --- | --- |
| CFB1 | `key.cfb1_decryptor(iv)` | `process_bits_in_place(&mut data, bits)` starts at the most significant bit of the first byte. Repack chunks that start mid-byte. |
| CFB8 | `key.cfb8_decryptor(iv)` | `process_in_place(&mut data)` accepts any byte count. |
| CFB64 | `key.cfb64_decryptor(iv)` | Use `process_in_place` for whole 8-byte segments. Pass any short tail to `finish`, which consumes the session. |
| Inverse CBC | `key.cbc_inverse_decryptor(iv)` | `process_in_place` takes whole blocks and uses the encryption primitive during CBC decryption. |

To reproduce an encryption vector, change `decrypt` to `encrypt` in the
selector and `decryptor` to `encryptor` in the constructor.

## Use an installed shared library

The [standalone Rust client](/rust/operations/) selects DES, two-key TDEA
or three-key TDEA from the byte length passed to
[`cipher::Cipher::new`](/rustdoc/tiny_crypto_host/). For CBC, use
`Cipher::new(Mode::DesCbc, Direction::Decrypt, &key_bytes)`, then
`set_iv(&iv)` once per record and `update(&mut data)` for whole blocks.
`Mode::DesEcb` takes a single block without an IV. The other choices are
`DesCbcInverse`, `DesCtr`, `DesOfb`, `DesCfb1`, `DesCfb8` and `DesCfb64`.
Use `update_bits` for CFB1 when the last byte contains unused bits.
