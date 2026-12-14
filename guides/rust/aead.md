<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate and encrypt packets in Rust

A receiver needs the version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
Authenticated encryption with associated data (AEAD) lets the sender
protect that header and encrypt the payload in a single operation.

A `seal` call returns a separate authentication tag. An `open` call checks
the tag and recovers the plaintext. Use the plaintext only after `Ok(())`.
The examples below change a tag or an authenticated field and check that
the receiver rejects the packet.

## Set up the examples

From the parent directory of your library checkout, create a sibling
application. Enable both directions of the five modes for this lesson.

```sh
cargo new aead-check
cd aead-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features aes128-gcm-seal,aes128-gcm-open,aes128-ccm-seal,aes128-ccm-open,aes128-eax-seal,aes128-eax-open,aes128-eax-prime-seal,aes128-eax-prime-open,aes128-siv-seal,aes128-siv-open
```

Each Rust block is a complete program. Save one at a time in `src/main.rs`
and run `cargo run`. The fixed keys and nonces are public test values.
Use secret keys in your application. For modes that take a nonce, reserve
a unique nonce for each packet under its key, including across restarts.

For a device that only receives AES-256-GCM packets, select
`aes256-gcm-open` and use `gcm::Aes256`. The prefixes `aes128`, `aes192`
and `aes256` select 16-, 24- and 32-byte AES keys. SIV needs two such keys.

## GCM with a visible version number

Here the sender encrypts the seven bytes of `payload`. Keep the 12-byte
nonce and 16-byte tag with the header and ciphertext. Try opening the
same ciphertext first with version `v1`, then with `v2`.

```rust
use tiny_crypto_rust::aead::gcm::{Aes128, Nonce, Tag, TagLength};
use tiny_crypto_rust::Error;

fn main() -> Result<(), Error> {
    let mut secret = [0; 16];
    secret[0] = 0x41;
    let key = Aes128::new(secret);
    let mut number = [0; 12];
    number[0] = 0x22;
    let nonce = Nonce::new(&number)?;
    let mut packet = *b"payload";
    let tag = key.seal_in_place(nonce, b"v1", &mut packet, TagLength::FULL)?;
    let ciphertext = packet;

    key.open_in_place(nonce, b"v1", &mut packet, &tag)?;
    assert_eq!(&packet, b"payload");

    let mut copy = ciphertext;
    assert_eq!(key.open_in_place(nonce, b"v2", &mut copy, &tag), Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    copy = ciphertext;
    assert_eq!(key.open_in_place(nonce, b"v1", &mut copy, &damaged), Err(Error::Invalid));
    println!("Changed version and changed tag rejected");
    Ok(())
}
```

The first failure shows why the receiver must keep the exact header bytes.
The second shows that `Tag::from_bytes` checks the tag's size. Only the
open operation can decide whether that tag belongs to this packet.

Use 16-byte tags when the protocol permits. GCM supports 12 through 16
bytes and two short sizes, 4 and 8 bytes. For short tags, enforce the
packet and per-key limits in [NIST SP 800-38D, Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).

To encrypt a message in chunks, start `key.sealer(nonce, TagLength::FULL)?`.
Feed the header through `update_aad` before calling `update` on any payload
slice. Call `finalize` once to obtain the tag. The receiver opens the complete
packet. If the original packet must stay available, use `open_into` with
a separate output buffer.

## CCM with a known packet length

CCM needs the full payload and header lengths when it starts. The nonce
uses 7 to 13 bytes. A longer nonce leaves fewer bytes to encode the
payload length. With 12 nonce bytes the limit is 16,777,215 payload bytes.
With 13 the limit falls to 65,535. Check `maximum_payload_bytes` before
allocating space for a received packet.

```rust
use tiny_crypto_rust::aead::ccm::{Aes128, Nonce, Tag, TagLength};
use tiny_crypto_rust::Error;

fn main() -> Result<(), Error> {
    let mut secret = [0; 16];
    secret[0] = 0x42;
    let key = Aes128::new(secret);
    let mut number = [0; 12];
    number[0] = 0x22;
    let nonce = Nonce::new(&number)?;
    assert_eq!(nonce.maximum_payload_bytes(), 16_777_215);
    assert!(matches!(Nonce::new(&[0; 6]), Err(Error::Argument)));

    let mut ciphertext = [0; 7];
    let tag = key.seal_into(nonce, b"v1", b"payload", &mut ciphertext, TagLength::FULL)?;
    let mut output = [0; 7];
    key.open_into(nonce, b"v1", &ciphertext, &mut output, &tag)?;
    assert_eq!(&output, b"payload");

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    let result = key.open_into(nonce, b"v1", &ciphertext, &mut output, &damaged);
    assert_eq!(result, Err(Error::Invalid));
    assert_eq!(output, [0; 7]);
    println!("CCM cleared the rejected output");
    Ok(())
}
```

CCM permits even tag lengths from 4 through 16 bytes. Use
`TagLength::try_from(length)?` for a protocol with a fixed shorter tag.
Check that the received length matches the negotiated length before
constructing a `Tag`. Short tags require limits on data and verification
attempts under each key.

## EAX with a separate nonce and header

The nonce distinguishes messages. The header describes them. Two EAX
packets can carry the same `v1` header if each gets a distinct nonce.
The tag covers both fields and the ciphertext.

```rust
use tiny_crypto_rust::aead::eax::{Aes128, Tag, TagLength};
use tiny_crypto_rust::Error;

fn main() -> Result<(), Error> {
    let mut secret = [0; 16];
    secret[0] = 0x43;
    let key = Aes128::new(secret);
    let mut nonce = [0; 12];
    nonce[0] = 0x22;
    let mut data = *b"payload";
    let tag = key.seal_in_place(&nonce, b"v1", &mut data, TagLength::FULL)?;
    let mut copy = data;
    key.open_in_place(&nonce, b"v1", &mut data, &tag)?;
    assert_eq!(&data, b"payload");

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    let result = key.open_in_place(&nonce, b"v1", &mut copy, &damaged);
    assert_eq!(result, Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);
    println!("EAX rejected the altered tag");
    Ok(())
}
```

EAX accepts a nonce slice and a tag length of 1 to 16 bytes. Use the full
16 bytes when the protocol permits it. The size of the nonce and the
length of the tag are independent.

## EAX-prime for ANSI C12.22

In EAX-prime the cleartext header also serves as the nonce. The library
returns a four-byte tag in wire order. Use the dedicated `eax_prime`
module because C12.22 also changes how the tag is calculated. Here `v1` stands in for a single test
header. For actual packets, construct the complete unique header according
to C12.22 and follow the protocol's key usage limits.

```rust
use tiny_crypto_rust::{aead::eax_prime::Aes128, Error};

fn main() -> Result<(), Error> {
    let mut secret = [0; 16];
    secret[0] = 0x44;
    let key = Aes128::new(secret);
    let mut data = *b"payload";
    let mut tag = key.seal_in_place(b"v1", &mut data)?;
    assert_eq!(tag.len(), 4);
    let mut copy = data;
    key.open_in_place(b"v1", &mut data, &tag)?;
    assert_eq!(&data, b"payload");

    tag[0] ^= 1;
    assert_eq!(key.open_in_place(b"v1", &mut copy, &tag), Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);
    println!("EAX-prime rejected the altered tag");
    Ok(())
}
```

## SIV with two distinct header fields

Suppose a record has a version `v1` and an identifier `42`. If you join the
fields as `v142`, the same bytes could also mean version `v14` and identifier
`2`. AES-SIV authenticates the boundaries and order of separate components.
This program tries both interpretations.

```rust
use tiny_crypto_rust::aead::siv::{Aes128, AssociatedData};
use tiny_crypto_rust::Error;

fn main() -> Result<(), Error> {
    let key = Aes128::new(core::array::from_fn(|i| i as u8));
    let fields = [AssociatedData::new(b"v1"), AssociatedData::new(b"42")];
    let mut data = *b"payload";
    let mut tag = key.seal_in_place(&fields, &mut data)?;
    let ciphertext = data;
    key.open_in_place(&fields, &mut data, &tag)?;
    assert_eq!(&data, b"payload");

    let changed = [AssociatedData::new(b"v14"), AssociatedData::new(b"2")];
    let mut copy = ciphertext;
    assert_eq!(key.open_in_place(&changed, &mut copy, &tag), Err(Error::Invalid));

    tag[0] ^= 1;
    copy = ciphertext;
    assert_eq!(key.open_in_place(&fields, &mut copy, &tag), Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);
    println!("SIV rejected the changed boundary and altered tag");
    Ok(())
}
```

For `siv::Aes128` the first 16 key bytes belong to CMAC and the next
16 to CTR. The corresponding AES-192 and AES-256 bundles need 48 and
64 bytes. The synthetic IV serves as the 16-byte tag.

[RFC 5297](https://www.rfc-editor.org/rfc/rfc5297.html) allows up to
126 associated-data components, including empty ones. The deterministic
example reveals when two records have identical fields and plaintext under
the same key. For nonce-based SIV, pass the nonce as the final component.

Dropping a key clears the library's private copy. Clear any original key
bytes and plaintext your application retains. If a legacy format specifies
[AES-CBC or CTR](/rust/aes/), check its separate
[message authentication code](/rust/mac/) as the format requires.

## Use an installed shared library

In the [standalone Rust client](/rust/operations/), construct
`aead::Aead::new(mode, &key_bytes)` for GCM, CCM, EAX or EAX-prime.
Call `seal_in_place` with the nonce, associated data, mutable payload
and a mutable tag buffer. For EAX-prime, select `Mode::EaxPrime`,
call `with_short_tag()`, put the header in the nonce argument and pass
`&[]` as associated data. Use the same settings for `open_in_place`.
For SIV, `siv::seal_in_place` and `siv::open_in_place` take the combined
key and the ordered components as `&[&[u8]]`.
