<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# DES and Triple DES in Rust

Use DES and Triple DES (TDEA or 3DES) to read legacy records and reproduce
their test vectors. [NIST withdrew its TDEA recommendation in 2024](https://csrc.nist.gov/pubs/sp/800/67/r2/final).
Choose [authenticated encryption](/rust/aead/) for new records.

Start by checking the key length and mode in the format specification.
Single DES and both TDEA variants use 8-byte blocks. A 24-byte key selects
three-key TDEA. A 24-byte ciphertext could have come from any of the three.

## Check one DES block and two TDEA records

Create a sibling project from the directory containing your `tiny-crypto-c`
checkout. Select the single DES block operations, two-key CBC decryption, three-key TDEA CBC
and the two stream modes used below.

The single-block check uses one-key DES, which needs the
[`footgun-single-des` feature](/footguns-rust/#one-key-des). It is off by
default because exhaustive search recovers a 56-bit key. Leave it off unless a
card or device protocol requires DES. Two- and three-key TDEA are deprecated and need no switch.

```sh
cargo new legacy-record
cd legacy-record
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features des-block-encrypt,des-block-decrypt,tdea2-cbc-decrypt,tdea3-cbc-encrypt,tdea3-cbc-decrypt,tdea3-ctr,tdea3-ofb,footgun-single-des
```

Each Rust block is a complete program. Save one at a time in `src/main.rs`.
Use `cargo run` for the first two programs. All keys and IVs are public
test values. The first test encrypts one DES block in electronic
codebook (ECB) mode. The second checks cipher block chaining (CBC) against
a known ciphertext, then reads the record back in two pieces.

The last check reads a two-key 3DES record. Its key is the 16 bytes
`0123456789abcdef23456789abcdef01`. The cipher uses the first eight
bytes again for the third DES step. With the same IV and text, this
produces `134b98f8eeb3f6079f1a82e0640d5f2f`. Both CBC records are 16
bytes long. Use the key format to choose between them.

```rust
use tiny_crypto_rust::des::{Des, Tdea2Key, Tdea3Key};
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

    let two_key = Tdea2Key::new(&0x0123456789abcdef23456789abcdef01_u128.to_be_bytes())?;
    let mut record = 0x134b98f8eeb3f6079f1a82e0640d5f2f_u128.to_be_bytes();
    two_key.cbc_decryptor(iv).process_in_place(&mut record)?;
    assert_eq!(record, plaintext);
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

## Process a short first read with CTR and OFB

Counter mode (CTR) and output feedback (OFB) both accept partial reads.
Here the first read delivers three bytes. The next call uses the five
remaining bytes from the first keystream block before moving to the next
block. Start a fresh session at the same initial value to decrypt.

This test deliberately gives both modes the same initial bytes to show
where their outputs diverge. CTR increments the eight-byte big-endian
counter. OFB feeds the first keystream block back into the cipher.
Check both ciphertext blocks. The first one alone cannot distinguish
the two modes in this example.

```rust
use tiny_crypto_rust::{des::Tdea3Key, Error};

fn main() -> Result<(), Error> {
    let key = Tdea3Key::new(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ])?;
    let initial = 0x1234567890abcdef_u64.to_be_bytes();
    let plain = *b"Now is the time ";
    let mut data = plain;

    let mut ctr = key.ctr(initial);
    ctr.apply_in_place(&mut data[..3])?;
    ctr.apply_in_place(&mut data[3..])?;
    assert_eq!(data, 0xee7ec75c1a101301e26ace7f78596747_u128.to_be_bytes());
    key.ctr(initial).apply_in_place(&mut data)?;
    assert_eq!(data, plain);

    let mut ofb = key.ofb(initial);
    ofb.apply_in_place(&mut data[..3])?;
    ofb.apply_in_place(&mut data[3..])?;
    assert_eq!(data, 0xee7ec75c1a1013019a8a610002668e07_u128.to_be_bytes());
    key.ofb(initial).apply_in_place(&mut data)?;
    assert_eq!(data, plain);

    let mut last = key.ctr([0xff; 8]);
    assert_eq!(last.apply_in_place(&mut data), Err(Error::Limit));
    assert_eq!(data, plain);
    last.apply_in_place(&mut data[..8])?;
    println!("TDEA counter and output feedback checks passed.");
    Ok(())
}
```

The last counter value supplies exactly eight bytes. The 16-byte request
would wrap the counter, so the library returns `Error::Limit` and preserves
both the message and the stream position. A sender must keep counter ranges
disjoint under one key and use a unique IV for each OFB message.

## Read feedback modes and inverse CBC

A device specification might say CFB1, CFB8 or CFB64. The number counts
bits of ciphertext fed back into the cipher at a time. It changes the
ciphertext even when the key, IV and plaintext are identical.

Save these selectors in `crypto.toml` beside `Cargo.toml`. They enable
both directions of the three feedback sizes and inverse CBC. For a reader
that only processes three-key CFB8, keep `tdea3-cfb8-decrypt`.

```toml
schema = 1
select = [
  "tdea3-cfb1-encrypt", "tdea3-cfb1-decrypt",
  "tdea3-cfb8-encrypt", "tdea3-cfb8-decrypt",
  "tdea3-cfb64-encrypt", "tdea3-cfb64-decrypt",
  "tdea3-cbc-encrypt-inverse", "tdea3-cbc-decrypt-inverse",
]
```

Replace `src/main.rs` with the program below and run
`TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run`.

### Compare a 13-bit field with a 13-byte field

For CFB1, the first 13 bits occupy one byte and the upper five bits of
the next. Check that the remaining three bits survive. Each call starts
at the most significant bit of its input slice, so repack a field that
starts partway through a byte.

CFB8 accepts any byte count. CFB64 accepts complete eight-byte segments
during the message. Use `finish` for the last five bytes of a 13-byte
record. It consumes the session, so a later update would fail to compile.

```rust
use tiny_crypto_rust::{des::Tdea3Key, Error};

fn main() -> Result<(), Error> {
    let key = Tdea3Key::new(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ])?;
    let iv = 0x1234567890abcdef_u64.to_be_bytes();
    let plain = *b"Now is the time ";

    let mut bits = [plain[0], plain[1]];
    key.cfb1_encryptor(iv).process_bits_in_place(&mut bits, 13)?;
    assert_eq!(bits, [0xd9, 0xe7]);
    assert_eq!(bits[1] & 7, plain[1] & 7);
    key.cfb1_decryptor(iv).process_bits_in_place(&mut bits, 13)?;
    assert_eq!(bits, plain[..2]);

    let mut data = plain;
    let mut cfb8 = key.cfb8_encryptor(iv);
    cfb8.process_in_place(&mut data[..3])?;
    cfb8.process_in_place(&mut data[3..])?;
    assert_eq!(data, 0xee9b04ffcacec80670606800fa2ee5df_u128.to_be_bytes());
    key.cfb8_decryptor(iv).process_in_place(&mut data)?;
    assert_eq!(data, plain);

    let mut cfb64 = key.cfb64_encryptor(iv);
    cfb64.process_in_place(&mut data[..8])?;
    let tail = &mut data[8..13];
    assert_eq!(cfb64.process_in_place(tail), Err(Error::Argument));
    cfb64.finish(tail)?;
    assert_eq!(data[..13], [
        0xee, 0x7e, 0xc7, 0x5c, 0x1a, 0x10, 0x13, 0x01,
        0xc4, 0xab, 0x2f, 0x10, 0x46,
    ]);
    let mut reader = key.cfb64_decryptor(iv);
    reader.process_in_place(&mut data[..8])?;
    reader.finish(&mut data[8..13])?;
    assert_eq!(data, plain);
    println!("CFB1, CFB8 and CFB64 checks passed.");
    Ok(())
}
```

### Decode inverse CBC

A few legacy protocols reverse the block primitive inside CBC.
An inverse CBC sender uses the block decryption operation after combining
the plaintext with the chaining value. The receiver uses block encryption.
Select the session by the direction of the message. A receiver still calls
`cbc_inverse_decryptor`. The following example uses the same manifest and
run command as the feedback example.

```rust
use tiny_crypto_rust::{des::Tdea3Key, Error};

fn main() -> Result<(), Error> {
    let key = Tdea3Key::new(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ])?;
    let iv = 0x1234567890abcdef_u64.to_be_bytes();
    let plain = *b"Now is the time ";
    let mut data = plain;
    let mut sender = key.cbc_inverse_encryptor(iv);
    sender.process_in_place(&mut data[..8])?;
    sender.process_in_place(&mut data[8..])?;
    assert_eq!(data, 0xff421b4bb38e2b327d1291bcfbdc2734_u128.to_be_bytes());
    key.cbc_inverse_decryptor(iv).process_in_place(&mut data)?;
    assert_eq!(data, plain);
    println!("Both inverse CBC blocks match.");
    Ok(())
}
```

## Use an installed shared library

The [standalone Rust client](/rust/operations/) selects DES, two-key TDEA
or three-key TDEA from the byte length passed to
[`cipher::Cipher::new`](/rustdoc/tiny_crypto_host/). For CBC, use
`Cipher::new(Mode::DesCbc, Direction::Decrypt, &key_bytes)`, then
`set_iv(&iv)` once per record and `update(&mut data)` for whole blocks.
`Mode::DesEcb` takes a single block without an IV. The other choices are
`DesCbcInverse`, `DesCtr`, `DesOfb`, `DesCfb1`, `DesCfb8` and `DesCfb64`.
Use `update_bits` for CFB1 when the last byte contains unused bits.
