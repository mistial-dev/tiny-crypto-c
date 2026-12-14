<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Authenticate a message in Rust

A sender and receiver share a secret key. The sender sends `payload`
in the clear along with a message authentication code (MAC). The receiver
checks the tag before acting on the message. Anyone who can read the
packet can still read its contents. For private data, use
[authenticated encryption](/rust/aead/).

Start with HMAC if you want to see what happens when one bit changes.
For an existing protocol, match the specified algorithm, key format,
padding and tag length. The two legacy examples both produce eight bytes.
Their tags have different values even for the same message.

## Set up the examples

From the parent directory of your library checkout, create a sibling
application. The Cargo features below enable generation and verification
for HMAC-SHA-256, AES-CMAC, three-key TDEA-CMAC and KMAC256.

```sh
cargo new mac-check
cd mac-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features hmac-sha256-generate,hmac-sha256-verify,aes128-cmac-generate,aes128-cmac-verify,tdea3-cmac-generate,tdea3-cmac-verify,kmac256-generate,kmac256-verify
```

ISO 9797-1 also needs the algorithm and padding method. Save these
selectors in `crypto.toml` beside `Cargo.toml` for the retail MAC example.

```toml
schema = 1
select = [
  "iso9797-alg3-tdea2-method2-generate",
  "iso9797-alg3-tdea2-method2-verify",
]
```

Each Rust block is a complete program. Save one at a time in
`src/main.rs` and run the following command. The example keys are
public test values. Provision a separate secret for each application
purpose.

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

## HMAC-SHA-256 with a changed tag

The sender sees a seven-byte message. The receiver may have collected it
from several reads. The example checks that splitting at byte three gives
the same 32-byte tag, then changes the low bit of the first tag byte.

```rust
use tiny_crypto_rust::{mac::hmac::Sha256, Error};

fn main() -> Result<(), Error> {
    let mut key = [0; 32];
    key[0] = 0x41;
    let mut tag = Sha256::authenticate(&key, b"payload")?;

    let mut chunks = Sha256::authenticator(&key)?;
    chunks.update(b"pay")?;
    chunks.update(b"load")?;
    assert_eq!(chunks.finalize()?, tag);

    Sha256::verify(&key, b"payload", &tag)?;
    tag[0] ^= 1;
    assert_eq!(Sha256::verify(&key, b"payload", &tag), Err(Error::Invalid));
    println!("HMAC rejected the changed tag");
    Ok(())
}
```

Use the library's verifier for received tags. The equality assertion here
checks two results produced locally. For a protocol that expects all
32 bytes, reject any other length before calling `verify`. The library
also supports protocols that specify a truncated tag.

## AES-CMAC with a published test vector

A protocol might specify CMAC with a 16-byte AES key. Start with
[example 2 in RFC 4493, section 4](https://www.rfc-editor.org/rfc/rfc4493.html#section-4).
The message is exactly one full AES block. Passing those 16 bytes to
`authenticate` lets CMAC apply its own final-block rule.

```rust
use tiny_crypto_rust::{mac::cmac::Aes128, Error};

fn main() -> Result<(), Error> {
    let key = Aes128::new([
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    ]);
    let message = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    ];
    let mut tag = key.authenticate(&message)?;
    assert_eq!(tag, [
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
        0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c,
    ]);
    key.verify(&message, &tag)?;
    tag[0] ^= 1;
    assert_eq!(key.verify(&message, &tag), Err(Error::Invalid));
    println!("AES-CMAC matches RFC 4493 example 2");
    Ok(())
}
```

For 24- or 32-byte AES keys, use `Aes192` or `Aes256` and change the
Cargo prefix to `aes192` or `aes256`. All three produce a full 16-byte
tag. If a card protocol chains CMAC values across commands, start with
`key.authenticator()?` and call `set_chaining_value` with the specified
16-byte value before the first nonempty update. Ordinary CMAC starts
with its default state.

## Three-key TDEA-CMAC for legacy records

A three-key Triple DES (TDEA) bundle holds three consecutive eight-byte
keys. A full TDEA-CMAC tag occupies eight bytes. This test checks the
whole tag after reading the input in two pieces.

```rust
use tiny_crypto_rust::{mac::des_cmac::Tdea3Key, Error};

fn main() -> Result<(), Error> {
    let key = Tdea3Key::new([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ]);
    let mut stream = key.authenticator()?;
    stream.update(b"pay")?;
    stream.update(b"load")?;
    let mut tag = stream.finalize()?;
    assert_eq!(tag, [0xb1, 0x5e, 0x40, 0xd9, 0xf4, 0x76, 0x47, 0x37]);
    key.verify(b"payload", &tag)?;
    tag[0] ^= 1;
    assert_eq!(key.verify(b"payload", &tag), Err(Error::Invalid));
    println!("TDEA-CMAC rejected the changed tag");
    Ok(())
}
```

The `des_cmac` module also has `Des` for eight-byte keys and `Tdea2Key`
for 16-byte keys. Select the corresponding `des` or `tdea2` prefix for
`-cmac-generate` and `-cmac-verify`. Keep these operations for
[legacy DES and TDEA formats](/rust/des/).

## ISO 9797-1 retail MAC with Method 2 padding

This format specifies Algorithm 3 with a two-key TDEA bundle and padding
Method 2. For the seven bytes of `payload`, the library appends `80` in
hexadecimal to fill the eighth byte. Passing a pre-padded message would
cause the library to add another block.

```rust
use tiny_crypto_rust::{mac::iso9797::alg3_tdea2::Method2, Error};

fn main() -> Result<(), Error> {
    let key = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ];
    let mut tag = Method2::authenticate(&key, b"payload")?;
    assert_eq!(tag, [0x0c, 0xb4, 0x3f, 0x9e, 0xc8, 0xd6, 0x35, 0xae]);
    Method2::verify(&key, b"payload", &tag)?;
    tag[0] ^= 1;
    assert_eq!(Method2::verify(&key, b"payload", &tag), Err(Error::Invalid));
    println!("Retail MAC rejected the changed tag");
    Ok(())
}
```

Select the padding in both the Rust type and the manifest.

| Type | Selector | Final block |
| --- | --- | --- |
| `NoPadding` | `aligned` | Supply one or more complete eight-byte blocks. |
| `Method1` | `method1` | Fill a short block with zeros. An empty message uses one zero block. |
| `Method2` | `method2` | Append `0x80` and enough zeros to complete a block, even after a full block. |

For the first two choices, use a fixed message length or authenticate
the length separately. For example, Method 1 gives `payload` and
`payload\0` the same padded bytes. Match the format's algorithm as well.
Use `alg1-tdea2` or `alg1-tdea3` for Algorithm 1, `alg3-tdea2` for the
two-key retail MAC and `alg3-tdea3` for its three-key extension. Rust
module names use underscores where selectors use hyphens.

## KMAC256 with a customization string

Two applications might both send the bytes `payload`. KMAC256 can
include a customization string that identifies the purpose of the tag.
The receiver must supply exactly the same bytes. In this example changing
`demo` to `Demo` fails verification even with the original message and tag.

```rust
use tiny_crypto_rust::{mac::kmac256, Error};

fn main() -> Result<(), Error> {
    let key: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let mut tag = [0; 32];
    kmac256::authenticate_into(&key, b"payload", b"demo", &mut tag)?;
    assert_eq!(tag, [
        0xd0, 0xc2, 0xcc, 0xac, 0x5a, 0x4c, 0xe6, 0x46,
        0x7c, 0xea, 0xfb, 0x45, 0xb3, 0x20, 0xec, 0xd0,
        0x8a, 0x7d, 0x93, 0xe0, 0xb8, 0xc5, 0x73, 0x40,
        0x20, 0x54, 0xcf, 0x01, 0x38, 0xa4, 0xc9, 0xb1,
    ]);
    kmac256::verify(&key, b"payload", b"demo", &tag)?;
    let changed = kmac256::verify(&key, b"payload", b"Demo", &tag);
    assert_eq!(changed, Err(Error::Invalid));

    let mut shorter = [0; 16];
    kmac256::authenticate_into(&key, b"payload", b"demo", &mut shorter)?;
    assert_ne!(shorter, tag[..16]);
    tag[0] ^= 1;
    let damaged = kmac256::verify(&key, b"payload", b"demo", &tag);
    assert_eq!(damaged, Err(Error::Invalid));
    println!("KMAC256 rejected the changed purpose and changed tag");
    Ok(())
}
```

KMAC256 includes the output length in the calculation. For a 16-byte tag,
compute it into a 16-byte buffer. Taking the first half of the 32-byte
result would fail. Pass `&[]` when the format omits customization.
The regular methods require at least `kmac256::MIN_TAG_BYTES`. Use the
explicit short-tag methods only for formats that specify a shorter tag
and limit failed verification attempts per key.

## Decide which bytes to authenticate

Specify the exact encoding of every field. A newline after `payload`
changes the tag. If a receiver must detect replay, include a sequence
number in the authenticated bytes and track the numbers already accepted.
A valid tag alone can travel with a replayed message.

Treat `Error::Invalid` as a failed verification. Reject malformed lengths
and return any other error to the caller. Finalizing a stream consumes it.
Dropping the authenticator clears its private state. Clear your own key
buffers after their last use. For unkeyed file digests, see
[SHA-2 and BLAKE2](/rust/hash/).

## Use an installed shared library

The [standalone Rust client](/rust/operations/) groups the operations in
`mac`. Choose `Algorithm::HmacSha256`, `Algorithm::AesCmac` or
`Algorithm::DesCmac` and call `generate` or `verify` with
`TagPolicy::Default` for full tags. The DES key length selects single DES
or the two- or three-key TDEA variant. Use `Kmac256` to set a customization
string. For the retail example, configure `Iso9797` with
`IsoAlgorithm::Algorithm3` and `Padding::Method2`.
