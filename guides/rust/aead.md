<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate and encrypt packets in Rust

A receiver needs the version number before it can decode a packet.
The version must stay visible, and changing it must invalidate the packet.
Authenticated encryption with associated data (AEAD) lets the sender
protect that header and encrypt the payload in a single operation.

A `seal` call returns a separate authentication tag. An `open` call takes
the tag length your protocol requires, checks the tag and recovers the
plaintext. Tags shorter than the mode's usual minimum go through the
`open_short_tag` methods. Use the plaintext only after `Ok(())`.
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
    let key = Aes128::new(&secret);
    let mut number = [0; 12];
    number[0] = 0x22;
    let nonce = Nonce::new(&number)?;
    let mut packet = *b"payload";
    let tag = key.seal_in_place(nonce, b"v1", &mut packet, TagLength::FULL)?;
    let ciphertext = packet;

    key.open_in_place(nonce, b"v1", &mut packet, &tag, TagLength::FULL)?;
    assert_eq!(&packet, b"payload");

    let mut copy = ciphertext;
    let result = key.open_in_place(nonce, b"v2", &mut copy, &tag, TagLength::FULL);
    assert_eq!(result, Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    copy = ciphertext;
    let result = key.open_in_place(nonce, b"v1", &mut copy, &damaged, TagLength::FULL);
    assert_eq!(result, Err(Error::Invalid));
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
    let key = Aes128::new(&secret);
    let mut number = [0; 12];
    number[0] = 0x22;
    let nonce = Nonce::new(&number)?;
    assert_eq!(nonce.maximum_payload_bytes(), 16_777_215);
    assert!(matches!(Nonce::new(&[0; 6]), Err(Error::Argument)));

    let mut ciphertext = [0; 7];
    let tag = key.seal_into(nonce, b"v1", b"payload", &mut ciphertext, TagLength::FULL)?;
    let mut output = [0; 7];
    key.open_into(nonce, b"v1", &ciphertext, &mut output, &tag, TagLength::FULL)?;
    assert_eq!(&output, b"payload");

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    let result = key.open_into(nonce, b"v1", &ciphertext, &mut output, &damaged, TagLength::FULL);
    assert_eq!(result, Err(Error::Invalid));
    assert_eq!(output, [0; 7]);
    println!("CCM cleared the rejected output");

    number[0] = 0x23;
    let second = Nonce::new(&number)?;
    let length = TagLength::try_from(6)?;
    let short = key.seal_into(second, b"v1", b"payload", &mut ciphertext, length)?;
    key.open_short_tag_into(second, b"v1", &ciphertext, &mut output, &short, length)?;
    assert_eq!(&output, b"payload");

    let mut altered = [0; 6];
    altered.copy_from_slice(short.as_bytes());
    altered[0] ^= 1;
    let damaged = Tag::from_bytes(&altered)?;
    assert_eq!(
        key.open_short_tag_into(second, b"v1", &ciphertext, &mut output, &damaged, length),
        Err(Error::Invalid)
    );
    assert_eq!(output, [0; 7]);
    print!("ccm-short");
    for field in [ciphertext.as_slice(), short.as_bytes()] {
        print!(" ");
        for byte in field {
            print!("{byte:02x}");
        }
    }
    println!();
    Ok(())
}
```

CCM permits even tag lengths from 4 through 16 bytes. The second packet
uses a fresh nonce and selects six bytes before sealing. CCM encodes
the tag length in the first block it authenticates, as shown in
[RFC 3610, section 2.2](https://www.rfc-editor.org/rfc/rfc3610.html#section-2.2).
Taking the first six bytes of a 16-byte tag gives the wrong result.

Use short tags only for an existing protocol that specifies them.
Enforce its limit on data and verification attempts per key. Check the
received length against the agreed length before constructing a `Tag`.
Reject any mismatch without retrying with a different length.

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
    let key = Aes128::new(&secret);
    let mut nonce = [0; 12];
    nonce[0] = 0x22;
    let mut data = *b"payload";
    let tag = key.seal_in_place(&nonce, b"v1", &mut data, TagLength::FULL)?;
    let mut copy = data;
    key.open_in_place(&nonce, b"v1", &mut data, &tag, TagLength::FULL)?;
    assert_eq!(&data, b"payload");

    let mut bytes = [0; 16];
    bytes.copy_from_slice(tag.as_bytes());
    bytes[0] ^= 1;
    let damaged = Tag::from_bytes(&bytes)?;
    let result = key.open_in_place(&nonce, b"v1", &mut copy, &damaged, TagLength::FULL);
    assert_eq!(result, Err(Error::Invalid));
    assert_eq!(copy, [0; 7]);
    println!("EAX rejected the altered tag");

    nonce[0] = 0x23;
    let length = TagLength::try_from(4)?;
    let mut second = *b"payload";
    let short = key.seal_in_place(&nonce, b"v1", &mut second, length)?;
    let ciphertext = second;
    key.open_short_tag_in_place(&nonce, b"v1", &mut second, &short, length)?;
    assert_eq!(&second, b"payload");

    let mut altered = [0; 4];
    altered.copy_from_slice(short.as_bytes());
    altered[0] ^= 1;
    let damaged = Tag::from_bytes(&altered)?;
    second = ciphertext;
    assert_eq!(
        key.open_short_tag_in_place(&nonce, b"v1", &mut second, &damaged, length),
        Err(Error::Invalid)
    );
    assert_eq!(second, [0; 7]);
    print!("eax-short");
    for field in [ciphertext.as_slice(), short.as_bytes()] {
        print!(" ");
        for byte in field {
            print!("{byte:02x}");
        }
    }
    println!();
    Ok(())
}
```

EAX accepts a nonce slice and a tag length of 4 to 16 bytes. Open a tag
shorter than 8 bytes with `open_short_tag_in_place` or `open_short_tag_into`. Use the full
16 bytes when the protocol permits it. The size of the nonce and the
length of the tag are independent. The second packet keeps the 12-byte
nonce size, changes its value and selects a four-byte tag for a legacy
format. A shorter tag makes a successful guess more likely. Enforce the
format's exact tag length and failure limits. A failed full-tag check
must end processing for that packet.

## EAX-prime for ANSI C12.22

In EAX-prime the cleartext header also serves as the nonce. The library
returns a four-byte tag in wire order. Use the dedicated `eax_prime`
module because C12.22 also changes how the tag is calculated. The header
must be longer than 16 bytes, and a shorter one returns `Error::Argument`.
The header here is made-up test data. For actual packets, construct the
complete unique header according to C12.22 and follow the protocol's key
usage limits.

Tiny-Crypto 5.0 computes EAX-prime with the C12.22 counter and tag
rules, and records sealed by 4.0 fail to verify. Upgrade both ends
together.

```rust
use tiny_crypto_rust::{aead::eax_prime::Aes128, Error};

fn main() -> Result<(), Error> {
    let mut secret = [0; 16];
    secret[0] = 0x44;
    let key = Aes128::new(&secret);
    let header = b"meter=0001 message=0042";
    let mut data = *b"payload";
    let short = key.seal_in_place(&header[..16], &mut data);
    assert_eq!(short, Err(Error::Argument));
    let mut tag = key.seal_in_place(header, &mut data)?;
    assert_eq!(tag.len(), 4);
    let mut copy = data;
    key.open_in_place(header, &mut data, &tag)?;
    assert_eq!(&data, b"payload");

    tag[0] ^= 1;
    assert_eq!(key.open_in_place(header, &mut copy, &tag), Err(Error::Invalid));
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
    let key = Aes128::new(&core::array::from_fn(|i| i as u8));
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

## Stream an AES-GCM packet

A packet can arrive in chunks that end in the middle of an AES block.
Keep one sealer for the packet. Here the 64-byte header arrives in reads
of 7 and 57 bytes. Both reads go to `update_aad`. The 64-byte payload
arrives in reads of 13 and 51 bytes. Each `update` replaces the supplied
plaintext with ciphertext. GCM carries the partial block across calls.

Use the project from the start of this guide. The `aes128-gcm-seal`
feature includes streaming and one-shot encryption. `aes128-gcm-open`
checks the completed packet. Save this program in `src/main.rs` and run
`cargo run`.

This test replays [NIST AES-128-GCM example 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
to compare both APIs with a full tag and then with an eight-byte tag.
**Repeat a key and nonce only when replaying public test data.** In an
application, give each packet a fresh nonce under its key and fix the
tag length for the life of that key.

```rust
use tiny_crypto_rust::aead::gcm::{Aes128, Nonce, Tag, TagLength};
use tiny_crypto_rust::Error;

fn show(name: &str, bytes: &[u8]) {
    print!("{name} ");
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}

fn main() -> Result<(), Error> {
    let key = Aes128::new(&[
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    ]);
    let nonce = Nonce::new(&[
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
        0xde, 0xca, 0xf8, 0x88,
    ])?;
    let header = [
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
        0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97,
        0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d,
        0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd, 0xba, 0xaf,
        0x43, 0xb1, 0xcd, 0x7f, 0x59, 0x8e, 0xce, 0x23,
        0x88, 0x1b, 0x00, 0xe3, 0xed, 0x03, 0x06, 0x88,
        0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f,
        0x82, 0x23, 0x20, 0x71, 0x04, 0x72, 0x5d, 0xd4,
    ];
    let plaintext = [
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
        0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
        0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
        0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
        0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
    ];
    let expected_tag = [
        0x64, 0xc0, 0x23, 0x29, 0x04, 0xaf, 0x39, 0x8a,
        0x5b, 0x67, 0xc1, 0x0b, 0x53, 0xa5, 0x02, 0x4d,
    ];

    for length in [TagLength::FULL, TagLength::try_from(8)?] {
        let mut ciphertext = plaintext;
        let mut stream = key.sealer(nonce, length)?;
        stream.update_aad(&header[..7])?;
        stream.update_aad(&header[7..])?;
        stream.update(&mut ciphertext[..13])?;
        stream.update(&mut ciphertext[13..])?;
        let tag = stream.finalize()?;

        let mut single = plaintext;
        let reference = key.seal_in_place(nonce, &header, &mut single, length)?;
        assert_eq!(ciphertext, single);
        assert_eq!(tag, reference);
        assert_eq!(tag.as_bytes(), &expected_tag[..length.bytes()]);

        let mut recovered = [0; 64];
        if length.is_short() {
            key.open_short_tag_into(nonce, &header, &ciphertext, &mut recovered, &tag, length)?;
        } else {
            key.open_into(nonce, &header, &ciphertext, &mut recovered, &tag, length)?;
        }
        assert_eq!(recovered, plaintext);

        let mut damaged = expected_tag;
        damaged[0] ^= 1;
        let altered = Tag::from_bytes(&damaged[..length.bytes()])?;
        let result = if length.is_short() {
            key.open_short_tag_into(nonce, &header, &ciphertext, &mut recovered, &altered, length)
        } else {
            key.open_into(nonce, &header, &ciphertext, &mut recovered, &altered, length)
        };
        assert_eq!(result, Err(Error::Invalid));
        assert_eq!(recovered, [0; 64]);

        if length == TagLength::FULL {
            show("ciphertext", &ciphertext);
            show("tag", tag.as_bytes());
        } else {
            show("short", tag.as_bytes());
        }
    }
    Ok(())
}
```

The full tag is `64c0232904af398a5b67c10b53a5024d`. The short tag is
its first eight bytes. The receiver must enforce the agreed tag length
before constructing a `Tag` from the packet. Prefer the full 16 bytes.
A protocol that requires eight bytes must also enforce packet size and
per-key invocation limits from [NIST SP 800-38D, Appendix C](https://doi.org/10.6028/NIST.SP.800-38D).

The first payload update ends the header phase. `finalize` consumes the
sealer and returns the detached tag. If an update fails, discard the
partial packet. Dropping the sealer clears its state even if you abandon
it early. The receiver waits for the complete ciphertext and tag before
opening. A tag mismatch clears the plaintext output. Use the output only
after success and clear any plaintext and key copies you keep.

For the installed host library, use `gcm::GcmSealer::new` with a 16-byte
tag or `gcm::GcmSealer::with_short_tag` for the eight-byte case. The host
methods are `update_aad`, `update` and `finish`.
