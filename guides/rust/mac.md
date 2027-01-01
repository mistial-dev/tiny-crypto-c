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
for all five HMAC hashes, AES-CMAC, three-key TDEA-CMAC and KMAC256.
For just the first program, enable only `hmac-sha256-generate` and
`hmac-sha256-verify`.

```sh
cargo new mac-check
cd mac-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features hmac-sha1-generate,hmac-sha1-verify,hmac-sha224-generate,hmac-sha224-verify,hmac-sha256-generate,hmac-sha256-verify,hmac-sha384-generate,hmac-sha384-verify,hmac-sha512-generate,hmac-sha512-verify,aes128-cmac-generate,aes128-cmac-verify,tdea3-cmac-generate,tdea3-cmac-verify,kmac256-generate,kmac256-verify
```

The retail MAC example selects its algorithm and padding method in
`crypto.toml`. The streaming example also selects three AES key widths
for use at runtime. Save this file beside `Cargo.toml`.

```toml
schema = 1
select = [
  "iso9797-alg3-tdea2-method2-generate",
  "iso9797-alg3-tdea2-method2-verify",
  "aes128-dynamic-cmac-generate",
  "aes128-dynamic-cmac-verify",
  "aes192-dynamic-cmac-generate",
  "aes192-dynamic-cmac-verify",
  "aes256-dynamic-cmac-generate",
  "aes256-dynamic-cmac-verify",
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
    let key = Aes128::new(&[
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
    let key = Tdea3Key::new(&[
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

## Stream HMAC and KMAC256 and check short tags

Suppose an old record format reserves four bytes for the tag. For HMAC,
those four bytes are the start of the full tag. For KMAC256, request
four bytes when you finish the stream. Compare the first eight hex
digits in the two output columns to see the difference.

Use this example to check an existing format. A four-byte tag gives a
guesser only 32 bits to match. Enforce the exact length specified by
the format and limit failed attempts per key. Use full tags for new
formats and keep SHA-1 for legacy records.

The program uses the same public test key, bytes `40` through `5f` in
hexadecimal, in all six rows. Each row shows the algorithm, its full
tag and its four-byte tag. The HMAC types return arrays of different
sizes, so the macro repeats the same calls for each type. Read the
`Sha256` row as the first example with two extra checks, one for a
regular truncated tag and one for a short tag.

```rust
use tiny_crypto_rust::{
    mac::{
        hmac::{Sha1, Sha224, Sha256, Sha384, Sha512},
        kmac256,
    },
    Error,
};

fn show(name: &str, full: &[u8], short: &[u8]) {
    print!("{name}");
    for tag in [full, short] {
        print!(" ");
        for byte in tag {
            print!("{byte:02x}");
        }
    }
    println!();
}

fn changed<const N: usize>(mut tag: [u8; N]) -> [u8; N] {
    tag[0] ^= 1;
    tag
}

fn main() -> Result<(), Error> {
    let key: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let message = b"payload";

    macro_rules! check_hmac {
        ($hash:ident, $name:literal) => {{
            let full = $hash::authenticate(&key, message)?;
            let mut stream = $hash::authenticator(&key)?;
            stream.update(b"pay")?;
            stream.update(b"load")?;
            assert_eq!(stream.finalize()?, full);
            $hash::verify(&key, message, &full)?;
            assert_eq!(
                $hash::verify(&key, message, &changed(full)),
                Err(Error::Invalid)
            );

            let mut prefix = [0; $hash::MIN_TAG_BYTES];
            $hash::authenticate_into(&key, message, &mut prefix)?;
            assert_eq!(prefix, full[..prefix.len()]);
            $hash::verify(&key, message, &prefix)?;

            let mut short = [0; 4];
            $hash::authenticate_short_tag(&key, message, &mut short)?;
            assert_eq!(short, full[..4]);
            $hash::verify_short_tag(&key, message, &short)?;
            assert_eq!(
                $hash::verify_short_tag(&key, message, &changed(short)),
                Err(Error::Invalid)
            );
            show($name, &full, &short);
        }};
    }

    check_hmac!(Sha1, "hmac-sha1");
    check_hmac!(Sha224, "hmac-sha224");
    check_hmac!(Sha256, "hmac-sha256");
    check_hmac!(Sha384, "hmac-sha384");
    check_hmac!(Sha512, "hmac-sha512");

    let purpose = b"demo";
    let mut full = [0; 32];
    kmac256::authenticate_into(&key, message, purpose, &mut full)?;
    let mut short = [0; 4];
    kmac256::authenticate_short_tag(&key, message, purpose, &mut short)?;

    // Each finalization consumes its stream, so start one for each length.
    let read_record = || -> Result<_, Error> {
        let mut stream = kmac256::Authenticator::new(&key, purpose)?;
        stream.update(b"pay")?;
        stream.update(b"load")?;
        Ok(stream)
    };
    let mut streamed = [0; 32];
    read_record()?.finalize_into(&mut streamed)?;
    assert_eq!(streamed, full);
    kmac256::verify(&key, message, purpose, &full)?;
    assert_eq!(
        kmac256::verify(&key, message, purpose, &changed(full)),
        Err(Error::Invalid)
    );

    let mut streamed_short = [0; 4];
    read_record()?.finalize_short_tag(&mut streamed_short)?;
    assert_eq!(streamed_short, short);
    kmac256::verify_short_tag(&key, message, purpose, &short)?;
    assert_eq!(
        kmac256::verify_short_tag(&key, message, purpose, &changed(short)),
        Err(Error::Invalid)
    );
    show("kmac256", &full, &short);
    Ok(())
}
```

For HMAC, `TAG_BYTES` gives the full size. In this build the regular
range starts at 16 bytes for SHA-1, SHA-224 and SHA-256, 24 for SHA-384
and 32 for SHA-512. A stream always returns the full HMAC. For KMAC256
the regular range starts at eight bytes. The 32-byte length above is
a choice for this example.

Each module's `SHORT_TAG_MIN_BYTES` is four. The short methods accept
lengths from that floor up to, but excluding, `MIN_TAG_BYTES`. Using
the wrong method for a four-byte tag returns `Error::Argument`. A
changed four-byte tag passed to the short verifier returns
`Error::Invalid`. Reject the record in either case.

## Stream a record and verify a legacy four-byte tag

Suppose the first read returns seven bytes of a 16-byte record. Pass
those seven bytes to `update`, then pass the remaining nine. The stream
keeps the last block until `finalize`. The AES-128 example explicitly sets
the initial chaining value to zero to show how ordinary CMAC starts.
Set a different value only when a protocol supplies one through trusted
session state.

When you know the key width at compile time, use `cmac::Aes128` for a
16-byte key. When the width varies across records, `aes_dynamic::Cmac`
selects it from the key length at runtime. The program uses the same
three public keys as the [AES guide](/rust/aes/) and prints one full tag
for each width, followed by the two legacy tags for `payload`. Compare
the first three lines with example 2 for each key width in the
[NIST AES-CMAC examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf).

The four-byte checks are for existing formats that require exactly that
length. A short tag gives a guess a higher chance of succeeding. Limit
failed attempts per key, enforce the agreed length and prefer full tags
for new formats.

```rust
use tiny_crypto_rust::{
    aes_dynamic::{Cmac, Key},
    mac::{cmac::Aes128, des_cmac::Tdea3Key, iso9797::alg3_tdea2::Method2},
    Error,
};

fn show(name: &str, tag: &[u8]) {
    print!("{name} ");
    for byte in tag {
        print!("{byte:02x}");
    }
    println!();
}

fn changed<const N: usize>(mut tag: [u8; N]) -> [u8; N] {
    tag[0] ^= 1;
    tag
}

fn check_short(
    full: &[u8],
    short: [u8; 4],
    verify: impl Fn(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    assert_eq!(short, full[..4]);
    verify(&short)?;
    assert_eq!(verify(&changed(short)), Err(Error::Invalid));
    Ok(())
}

fn main() -> Result<(), Error> {
    let message = 0x6bc1bee22e409f96e93d7e117393172a_u128.to_be_bytes();
    let k128 = 0x2b7e151628aed2a6abf7158809cf4f3c_u128.to_be_bytes();
    let k192 = [
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
        0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
        0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
    ];
    let k256 = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    ];

    let fixed = Aes128::new(&k128);
    let mut stream = fixed.authenticator()?;
    stream.set_chaining_value(&[0; 16])?;
    stream.update(&message[..7])?;
    stream.update(&message[7..])?;
    let full = stream.finalize()?;
    assert_eq!(full, fixed.authenticate(&message)?);
    fixed.verify(&message, &full)?;
    assert_eq!(fixed.verify(&message, &changed(full)), Err(Error::Invalid));
    let mut short = [0; 4];
    fixed.authenticate_short_tag(&message, &mut short)?;
    check_short(&full, short, |tag| fixed.verify_short_tag(&message, tag))?;

    for (name, bytes) in [
        ("aes128", k128.as_slice()),
        ("aes192", k192.as_slice()),
        ("aes256", k256.as_slice()),
    ] {
        let mut stream = Cmac::new(bytes)?;
        stream.update(&message[..7])?;
        stream.update(&message[7..])?;
        let tag = stream.finalize()?;
        if bytes.len() == 16 {
            assert_eq!(tag, full);
        }
        let verifier = Key::new(bytes)?;
        verifier.verify_cmac(&message, &tag)?;
        assert_eq!(verifier.verify_cmac(&message, &changed(tag)), Err(Error::Invalid));
        show(name, &tag);
    }

    let tdea = Tdea3Key::new(&[
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    ]);
    let mut stream = tdea.authenticator()?;
    stream.update(b"pay")?;
    stream.update(b"load")?;
    let tag = stream.finalize()?;
    tdea.verify(b"payload", &tag)?;
    assert_eq!(tdea.verify(b"payload", &changed(tag)), Err(Error::Invalid));
    tdea.authenticate_short_tag(b"payload", &mut short)?;
    check_short(&tag, short, |s| tdea.verify_short_tag(b"payload", s))?;
    show("tdea", &tag);

    let retail = 0x0123456789abcdeffedcba9876543210_u128.to_be_bytes();
    let mut stream = Method2::authenticator(&retail)?;
    stream.update(b"pay")?;
    stream.update(b"load")?;
    let tag = stream.finalize()?;
    assert_eq!(tag, Method2::authenticate(&retail, b"payload")?);
    Method2::verify(&retail, b"payload", &tag)?;
    assert_eq!(
        Method2::verify(&retail, b"payload", &changed(tag)),
        Err(Error::Invalid)
    );
    Method2::authenticate_short_tag(&retail, b"payload", &mut short)?;
    check_short(&tag, short, |s| Method2::verify_short_tag(&retail, b"payload", s))?;
    show("retail", &tag);
    Ok(())
}
```

The dynamic AES verifier takes a full 16-byte CMAC. An invalid key
length returns `Error::Argument`. A valid width missing from the selected
build returns `Error::Unsupported`. Select the fixed-width API for a
protocol that needs a chaining value or a short tag.

The four-byte tags here are the leading bytes of the full results.
The prefix assertions check local test values. For a received tag use
`verify_short_tag`, which checks the tag in constant time. Both CMAC types
reserve their `_short_tag` methods for lengths below `MIN_TAG_BYTES`, eight
in this build. The retail MAC short methods accept four through seven
bytes.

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

Check the protocol length against `Algorithm::minimum_tag_len` for one-shot
HMAC and CMAC, or `Kmac256::minimum_tag_len` for KMAC. Pass the selected
`TagPolicy`. A result of `None` means that policy is unavailable. Check
the direction separately with `tag_len` or `available`.

Start a host CMAC stream with `Algorithm::AesCmac.stream(&key_bytes)?`.
Use `set_iv` before the first update when the protocol specifies a
chaining value. Call `update` for each chunk and `finish` with room
for the full tag. For the four-byte legacy examples, use `generate`
and `verify` with `TagPolicy::Short`.
