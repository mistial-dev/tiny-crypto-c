<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message with HMAC-SHA-256

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a 32-byte message authentication code (MAC).
The receiver uses the key and the exact message bytes to check the tag.
Anyone who can read the packet can read the message. For private data,
use [authenticated encryption](/rust/aead/).

## Change one bit in the tag

From the parent directory of your library checkout, create an application
with the two operations this example uses.

```sh
cargo new mac-check
cd mac-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features hmac-sha256-generate,hmac-sha256-verify
```

Save the program as `src/main.rs` and run `cargo run`.

The fixed inputs below are public test values. Use a secret key in your
application.

```rust
use tiny_crypto_rust::{mac::hmac::Sha256, Error};

fn main() -> Result<(), Error> {
    let key = [0x41; 32];
    let mut tag = Sha256::authenticate(&key, b"payload")?;
    Sha256::verify(&key, b"payload", &tag)?;
    tag[0] ^= 1;
    assert_eq!(Sha256::verify(&key, b"payload", &tag), Err(Error::Invalid));
    println!("Changed tag rejected");
    Ok(())
}
```

Expect `Changed tag rejected`. The first verification checks the tag that the
sender created. The second flips the low bit of its first byte. A receiver
should discard the message when verification fails.

## Decide which bytes to authenticate

Specify the exact encoding of every field. For example, a newline after
`payload` changes the tag. If a receiver must detect replay, include a
sequence number in the authenticated bytes and track the numbers already
accepted. A valid tag alone can travel with a replayed message.

Use the verifier with the tag length required by your protocol. This example
uses all 32 bytes. For an unkeyed file checksum, see [hashing](/rust/hash/).
