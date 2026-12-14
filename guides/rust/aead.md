<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Encrypt a packet and check its header

Suppose a receiver reads a version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
AES-GCM can authenticate that header along with the encrypted payload.
The header is called associated data.

Here the sender encrypts the seven bytes of `payload` and authenticates the
two bytes of `v1`. Keep the 12-byte nonce and 16-byte tag with the seven
ciphertext bytes. Both parties already have the same secret key.

## Open the same packet with two headers

From the parent directory of your library checkout, create an application
with the two operations this example uses.

```sh
cargo new aead-check
cd aead-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features aes128-gcm-seal,aes128-gcm-open
```

Save the program as `src/main.rs` and run `cargo run`.

The fixed inputs below are public test values. Use a secret key in your
application. Reserve a fresh nonce for each encryption.

```rust
use tiny_crypto_rust::{
    aead::gcm::{Aes128, Nonce, TagLength},
    Error,
};

fn main() -> Result<(), Error> {
    let key = Aes128::new([0x41; 16]);
    let nonce = Nonce::new(&[0x22; 12])?;
    let mut packet = *b"payload";
    let tag = key.seal_in_place(nonce, b"v1", &mut packet, TagLength::FULL)?;
    let mut copy = packet;
    key.open_in_place(nonce, b"v1", &mut packet, &tag)?;
    assert_eq!(&packet, b"payload");
    assert_eq!(key.open_in_place(nonce, b"v2", &mut copy, &tag), Err(Error::Invalid));
    println!("Changed header rejected");
    Ok(())
}
```

Expect `Changed header rejected`. The first open recovers `payload`.
The second changes only the version to `v2`. The tag still covers `v1`,
so the receiver must discard the packet.

## Put the packet on the wire

Choose a nonce allocation scheme that keeps each nonce unique under its key,
including across restarts. Send the original header bytes with the packet.
Even an extra space changes the associated data. Check the agreed tag length
before opening the packet and use the output only after a successful check.

If your format requires CBC or CTR, see [AES block modes](/rust/aes/).
Those modes need a separate authentication step specified by the protocol.
