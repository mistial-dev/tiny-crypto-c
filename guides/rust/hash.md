<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# SHA-2, legacy SHA-1 and BLAKE2 in Rust

A file reader might give you one byte on the first read and two on the
next. A hash covers the bytes in order. It should give the same answer
whether the reader returns `abc` in one call or `a` and `bc` in two.

Use a digest from a trusted source to check a download. Anyone who can
replace both the file and its digest can make them agree. For a protocol
where the sender and receiver share a secret, see
[message authentication codes](/rust/mac/).

## Hash a message in two reads

From the directory containing your `tiny-crypto-c` checkout, create a sibling
project. Each SHA feature enables both single-call and streaming hashing.
Use SHA-1 only to reproduce values in legacy formats. The `blake2` feature
includes BLAKE2s and BLAKE2b.

```sh
cargo new digest-check
cd digest-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha1,sha224,sha256,sha384,sha512,blake2
```

Save this program in `src/main.rs` and run `cargo run`. It prints eight
hexadecimal digests in the order you see below. Each SHA check compares
the two reads with a single call to `digest`. All eight results must match
the expected values computed with Python's `hashlib`. The BLAKE2s-256
result also appears in
[RFC 7693, Appendix B](https://www.rfc-editor.org/rfc/rfc7693.html#appendix-B).

```rust
use std::fmt::Write;
use tiny_crypto_rust::{
    blake2::{Blake2b, Blake2s},
    hash::{Sha1, Sha224, Sha256, Sha384, Sha512},
    Error,
};

fn check(bytes: &[u8], expected: &str) {
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("writing to a string");
    }
    assert_eq!(hex, expected);
    println!("{hex}");
}

fn main() -> Result<(), Error> {
    let mut sha1 = Sha1::new()?;
    let mut sha224 = Sha224::new()?;
    let mut sha256 = Sha256::new()?;
    let mut sha384 = Sha384::new()?;
    let mut sha512 = Sha512::new()?;
    let mut full = Blake2s::new(32)?;
    let mut short = Blake2s::new(16)?;
    let mut keyed = Blake2b::new_keyed(32, b"key")?;

    for chunk in [b"a".as_slice(), b"bc".as_slice()] {
        sha1.update(chunk)?;
        sha224.update(chunk)?;
        sha256.update(chunk)?;
        sha384.update(chunk)?;
        sha512.update(chunk)?;
        full.update(chunk)?;
        short.update(chunk)?;
        keyed.update(chunk)?;
    }

    let message = b"abc";
    let legacy = sha1.finalize()?;
    assert_eq!(legacy, Sha1::digest(message)?);
    check(&legacy, "a9993e364706816aba3e25717850c26c9cd0d89d");

    let d224 = sha224.finalize()?;
    assert_eq!(d224, Sha224::digest(message)?);
    check(&d224, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");

    let d256 = sha256.finalize()?;
    assert_eq!(d256, Sha256::digest(message)?);
    check(&d256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    let d384 = sha384.finalize()?;
    assert_eq!(d384, Sha384::digest(message)?);
    check(&d384, concat!(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163",
        "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ));

    let d512 = sha512.finalize()?;
    assert_eq!(d512, Sha512::digest(message)?);
    check(&d512, concat!(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ));

    let mut digest = [0; 32];
    full.finalize_into(&mut digest)?;
    check(&digest, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");

    let mut small = [0; 16];
    short.finalize_into(&mut small)?;
    check(&small, "aa4938119b1dc7b87cbad0ffd200d0ae");
    assert_ne!(small, digest[..16]);

    keyed.finalize_into(&mut digest)?;
    check(&digest, "0330531d097355a3f72e80d55c1245ccf79f1704431c6e3887938320442c23c0");

    let mut too_short = [0xaa; 16];
    let result = Blake2s::new(32)?.finalize_into(&mut too_short);
    assert_eq!(result, Err(Error::Argument));
    assert_eq!(too_short, [0xaa; 16]);
    Ok(())
}
```

The example keeps eight hashers alive so they can all process the same
two chunks. In your application, keep just the hasher your format requires.
The last digest uses the three ASCII bytes `key` as a public test key for
BLAKE2b-256. Supply your own secret for authentication.

When you replace the test chunks with file reads, pass `&buffer[..count]`
to each `update`. If the last read returns three bytes into a 4 KiB buffer,
the remaining 4,093 bytes may still contain data from a previous read.
Check the file for an extra newline if your digest of `abc` differs from
the one above.

## Choose the digest length

SHA-2 fixes the digest length in the type. Select `sha224`, `sha256`,
`sha384` or `sha512` for `hash::Sha224`, `Sha256`, `Sha384` or `Sha512`.
They return 28, 32, 48 and 64 bytes respectively. For an embedded build
that only streams SHA-256, use the `sha256-stream` selector in the
[application manifest](/rust-reference/#application-builds). The `sha256-oneshot` selector keeps
the single-call operation.

BLAKE2 includes the digest length in its calculation. To request a
16-byte digest, start with `Blake2s::new(16)` and finish into a 16-byte
array. Truncating the 32-byte result gives a different value.

| Type | Digest size | Optional key for `new_keyed` |
| --- | --- | --- |
| `blake2::Blake2s` | 1 to 32 bytes | 1 to 32 bytes |
| `blake2::Blake2b` | 1 to 64 bytes | 1 to 64 bytes |

If the protocol calls for keyed BLAKE2s, use
`Blake2s::new_keyed(32, &key_bytes)?`. An empty key returns
`Error::Argument`. A BLAKE2 update that would overflow its byte counter
returns `Error::Limit`. Stop on error so you never publish a digest of an
incomplete file.

Both finalizers consume the hasher. That includes the failed short-buffer
call above. To retry, start a new hasher and feed it the bytes again.
Dropping a hasher clears its private state. The application owns any key
and output buffers it supplied.

## Use an installed shared library

In the [standalone Rust client](/rust/operations/), import
`tiny_crypto_host::hashing::{Algorithm, Blake2}`. Start SHA-256 with
`Algorithm::Sha256.start()?` or unkeyed BLAKE2s with
`Blake2::S.start(32, &[])?`. Both streams accept `update(chunk)` and
return the digest slice from `finish(&mut output)`. Here the empty key
explicitly selects unkeyed hashing. Use `Blake2::S.start(16, &[])?` for
the shorter digest and `Blake2::B.start(32, b"key")?` for the keyed test.
For a complete message, `Algorithm::Sha256.digest(b"abc", &mut output)?`
returns a slice of your output buffer. Match the other SHA variants by
name and size the buffer with `digest_size()`.
