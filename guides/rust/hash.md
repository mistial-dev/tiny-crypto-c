<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# SHA-2 and BLAKE2 in Rust

A file reader might give you one byte on the first read and two on the
next. A hash covers the bytes in order. It should give the same answer
whether the reader returns `abc` in one call or `a` and `bc` in two.

Use a digest from a trusted source to check a download. Anyone who can
replace both the file and its digest can make them agree. For a protocol
where the sender and receiver share a secret, see
[message authentication codes](/rust/mac/).

## Hash a message in two reads

From the directory containing your `tiny-crypto-c` checkout, create a sibling
project. The `sha256` feature enables both the single-call and streaming
interfaces. The `blake2` feature includes BLAKE2s and BLAKE2b.

```sh
cargo new digest-check
cd digest-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256,blake2
```

Save this program in `src/main.rs` and run `cargo run`. Each algorithm
produces 32 bytes for this test. Check each against its own expected
digest. The BLAKE2s result also appears in
[RFC 7693, Appendix B](https://www.rfc-editor.org/rfc/rfc7693.html#appendix-B).

```rust
use tiny_crypto_rust::{blake2::Blake2s, hash::Sha256, Error};

fn main() -> Result<(), Error> {
    let mut sha = Sha256::new()?;
    let mut blake = Blake2s::new(32)?;

    for chunk in [b"a".as_slice(), b"bc".as_slice()] {
        sha.update(chunk)?;
        blake.update(chunk)?;
    }

    let sha_digest = sha.finalize()?;
    assert_eq!(sha_digest, Sha256::digest(b"abc")?);
    assert_eq!(sha_digest, [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ]);

    let mut digest = [0; 32];
    blake.finalize_into(&mut digest)?;
    assert_eq!(digest, [
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82,
    ]);

    let mut short = [0xaa; 16];
    let result = Blake2s::new(32)?.finalize_into(&mut short);
    assert_eq!(result, Err(Error::Argument));
    assert_eq!(short, [0xaa; 16]);
    println!("SHA-256 and BLAKE2s-256 match.");
    Ok(())
}
```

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
explicitly selects unkeyed hashing. For BLAKE2b use `Blake2::B`.
