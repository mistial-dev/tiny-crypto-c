<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# ChaCha20 and Salsa20 in Rust

A 70-byte message arrives in two pieces, seven bytes followed by 63.
Both ChaCha20 and Salsa20 produce 64 bytes of keystream at a time. After
processing the first piece, your stream still holds 57 bytes from its
first block. Keep that stream alive for the second piece. It will use
those 57 bytes and take six more from the next block.

These ciphers encrypt by combining each byte with a keystream byte using
XOR. Repeating the operation from the same starting point recovers the
message. If someone flips a ciphertext bit, the same bit flips in the
recovered plaintext. Use [authenticated encryption](/rust/aead/) for
new protocols. For an existing format with a separate
[message authentication code](/rust/mac/), verify it before accepting
the message.

## Run the split-message test

From the directory containing your `tiny-crypto-c` checkout, create a sibling
Cargo project. You can keep just the feature for your protocol in a device
build.

```sh
cargo new stream-record
cd stream-record
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features chacha20,salsa20
```

Save the program as `src/main.rs` and run `cargo run`. The public test key,
nonces and plaintext each count up from zero. Both ciphers start at block
one. The expected bytes come from an independent calculation with libsodium.
Checking the first eight ciphertext bytes tests the split at byte seven.
The last six test the move to the next block.

```rust
use tiny_crypto_rust::stream::{ChaCha20, Salsa20};
use tiny_crypto_rust::Error;

fn main() -> Result<(), Error> {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let plaintext: [u8; 70] = core::array::from_fn(|i| i as u8);

    let nonce: [u8; 12] = core::array::from_fn(|i| i as u8);
    let mut data = plaintext;
    let mut sender = ChaCha20::new(&key, &nonce, 1)?;
    sender.apply_keystream(&mut data[..7])?;
    sender.apply_keystream(&mut data[7..])?;
    assert_eq!(data[..8], [0x89, 0xfa, 0x0a, 0x03, 0x2d, 0x12, 0xa3, 0x47]);
    assert_eq!(data[64..], [0x39, 0x39, 0xfe, 0x8e, 0xa1, 0x51]);

    let mut receiver = ChaCha20::new(&key, &nonce, 1)?;
    receiver.apply_keystream(&mut data)?;
    assert_eq!(data, plaintext);

    let salsa_nonce: [u8; 8] = core::array::from_fn(|i| i as u8);
    let mut data = plaintext;
    let mut sender = Salsa20::new(&key, &salsa_nonce, 1)?;
    sender.apply_keystream(&mut data[..7])?;
    sender.apply_keystream(&mut data[7..])?;
    assert_eq!(data[..8], [0xa1, 0x3b, 0x29, 0x5a, 0xdd, 0x01, 0x7d, 0x8a]);
    assert_eq!(data[64..], [0xc7, 0x01, 0xfd, 0xa4, 0x96, 0x7a]);

    let mut receiver = Salsa20::new(&key, &salsa_nonce, 1)?;
    receiver.apply_keystream(&mut data)?;
    assert_eq!(data, plaintext);

    let mut last = ChaCha20::new(&key, &[0xff; 12], u32::MAX)?;
    let mut oversized = [0xaa; 65];
    assert_eq!(last.apply_keystream(&mut oversized), Err(Error::Limit));
    assert_eq!(oversized, [0xaa; 65]);
    last.apply_keystream(&mut oversized[..64])?;
    println!("Both streams recovered all 70 bytes.");
    Ok(())
}
```

## Keep the sender and receiver in sync

The receiver processes all 70 bytes in one call. Chunk boundaries can
differ because the two streams consume bytes in the same order. Both
sides must use the same key, nonce and initial block number. Starting a
new stream for the second piece would repeat the first seven keystream
bytes. Advancing the block counter manually would skip 57 bytes.

| Cipher | Key | Nonce | Counter in 64-byte blocks |
| --- | --- | --- | --- |
| [ChaCha20 as defined in RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.4) | 32 bytes | 12 bytes | `u32` |
| Salsa20/20 | 32 bytes | 8 bytes | `u64` |

Use the initial counter specified by the record format. A nonce identifies
one message under a key. Give each new message a unique nonce and keep
the keys for separate protocols independent. The counting values above
make the test reproducible.

## Handle the last block

At `u32::MAX`, ChaCha20 has one block left. A request for 65 bytes would
cross the limit. Both algorithms return `Error::Limit` before touching the
buffer or advancing the stream on such a request. The example can still
process 64 bytes after the failed call. End the record at the limit.
Restarting the counter with the same key and nonce would reuse keystream.

Each stream owns a copy of its key and nonce. Dropping the stream clears
its private state, including unused keystream. The original key array and
the mutable message buffer remain under your control.

## Use an installed shared library

The [standalone Rust client](/rust/operations/) exposes
`stream_cipher::{Algorithm, StreamCipher}`. Choose `Algorithm::ChaCha20` or
`Algorithm::Salsa20`. Check support with `StreamCipher::is_available(algorithm)`
and start with `StreamCipher::new(algorithm, &key, &nonce, 1)?`. The host
constructor takes a `u64` for both algorithms. Keep the ChaCha20 block
number within its 32-bit range. Call `apply_keystream` on the same stream
until the record ends.
