<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive separate session keys with HKDF in Rust

Suppose a client and server finish a [key exchange](/rust/ec/) with the
same shared secret. They need one key for sending requests and another for
sending replies. HKDF lets them start with that one secret and derive both
keys. Each side must agree on the salt, digest, context bytes and output
length for each direction.

Use `derive_into` for a single key. For several keys, call `extract` once
to get an intermediate pseudorandom key (PRK). Call `expand_into` with
that PRK and a different context, called `info`, for each key.

## Set up the five digest variants

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project. This exercise enables all three operations for each digest.
An application that only needs the combined SHA-256 call can select just
`hkdf-sha256-derive`. Keep SHA-1 for legacy formats.

```sh
cargo new derive-keys
cd derive-keys
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features hkdf-sha1-derive,hkdf-sha1-extract,hkdf-sha1-expand,hkdf-sha224-derive,hkdf-sha224-extract,hkdf-sha224-expand,hkdf-sha256-derive,hkdf-sha256-extract,hkdf-sha256-expand,hkdf-sha384-derive,hkdf-sha384-extract,hkdf-sha384-expand,hkdf-sha512-derive,hkdf-sha512-extract,hkdf-sha512-expand
```

## Check the same input three ways

Save this program in `src/main.rs` and run `cargo run`. It uses the inputs
from [RFC 5869, Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A.1)
for each digest. The RFC publishes the SHA-256 answer for this case.
The other four runs keep every input fixed and change only the hash.

The program prints five lines of public test data. Each line contains
the digest name and 42 bytes of output keying material in hexadecimal.
Keep actual session keys out of logs.

```rust
use tiny_crypto_rust::{
    kdf::hkdf::{InputPart, Sha1, Sha224, Sha256, Sha384, Sha512},
    Error,
};

fn main() -> Result<(), Error> {
    let ikm = [0x0b; 22];
    let salt = core::array::from_fn::<_, 13, _>(|i| i as u8);
    let info = core::array::from_fn::<_, 10, _>(|i| 0xf0 + i as u8);
    let parts = [InputPart::new(&ikm[..11]), InputPart::new(&ikm[11..])];

    // Run the same checks for each digest type and its own PRK length.
    macro_rules! check {
        ($hash:ident, $name:literal) => {{
            let mut output = [0; 42];
            $hash::derive_into(&salt, &ikm, &info, &mut output)?;

            let prk = $hash::extract(&salt, &ikm)?;
            let mut expanded = [0; 42];
            $hash::expand_into(prk.as_bytes(), &info, &mut expanded)?;
            assert_eq!(expanded, output);

            let mut split = [0; 42];
            $hash::derive_parts_into(&salt, &parts, &info, &mut split)?;
            assert_eq!(split, output);
            let split_prk = $hash::extract_parts(&salt, &parts)?;
            assert_eq!(split_prk.as_bytes(), prk.as_bytes());

            print!("{} ", $name);
            for byte in output {
                print!("{byte:02x}");
            }
            println!();
            output
        }};
    }

    check!(Sha1, "sha1");
    check!(Sha224, "sha224");
    let sha256 = check!(Sha256, "sha256");
    check!(Sha384, "sha384");
    check!(Sha512, "sha512");
    assert_eq!(sha256, [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43,
        0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90,
        0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65,
    ]);

    let prk = Sha256::extract(&salt, &ikm)?;
    let mut requests = [0; 32];
    let mut replies = [0; 32];
    Sha256::expand_into(prk.as_bytes(), b"example v1 client to server", &mut requests)?;
    Sha256::expand_into(prk.as_bytes(), b"example v1 server to client", &mut replies)?;
    assert_ne!(requests, replies);

    assert_eq!(
        Sha256::derive_into(&salt, &ikm, &info, &mut []),
        Err(Error::Limit)
    );
    assert_eq!(
        Sha256::expand_into(prk.as_bytes(), &info, &mut []),
        Err(Error::Limit)
    );
    let mut untouched = [0xaa; 32];
    assert_eq!(
        Sha256::expand_into(&[0; 31], &info, &mut untouched),
        Err(Error::Argument)
    );
    assert_eq!(untouched, [0xaa; 32]);
    Ok(())
}
```

## Choose the context and output length

The client encrypts requests with `requests`. The server uses that same
key to open them. Both sides use `replies` in the reverse direction.
A label like `send` would mean different things to each peer. Naming the
direction from both endpoints gives them the same bytes. In a real
protocol, follow its exact encoding and [authenticated encryption](/rust/aead/)
requirements.

The output slice sets the number of bytes to derive. For SHA-256 the PRK
is 32 bytes, so the 42-byte test exercises two expansion blocks. HKDF
uses the first 32 bytes and ten more from the next block. Asking for
32 bytes with the same PRK and `info` gives the same first 32 bytes.
Use separate labels to obtain independent keys.

An empty salt selects the RFC's all-zero salt. An `InputPart` borrows
one slice of the secret. HKDF reads the parts in order without inserting
separators. For a hybrid secret `Z || T`, supply `Z` first and `T` second
and pass the protocol's encoded `FixedInfo` as `info`.

## Handle limits and clear secrets

Each type exposes `PRK_BYTES` and `MAX_OUTPUT_BYTES`. The library accepts
output lengths from 1 through 255 times the digest length, up to 8,160
bytes for SHA-256. A zero or oversized request returns `Error::Limit`.
An expansion key shorter than `PRK_BYTES` returns `Error::Argument`.
Those checks leave the destination unchanged. Propagate any failure
before using the output.

The `Prk` returned by `extract` or `extract_parts` wipes its bytes on drop.
Keep input and output buffers separate and clear the original shared
secret and derived keys after their final use.

For the [installed Rust host binding](/rust/operations/), select the
digest with `hashing::Algorithm` and call `kdf::hkdf_derive`, or pair
`kdf::hkdf_extract` with `kdf::hkdf_expand`. There the caller also owns
the extraction buffer and clears it after the last expansion. For a
secret in several buffers, pass a slice such as `&[&ikm[..11], &ikm[11..]]`
to `kdf::hkdf_extract_parts` or `kdf::hkdf_derive_parts`. Both borrow up
to `kdf::HKDF_MAX_PARTS` (128) slices and treat an empty list as empty
input. The host binding copies the slice descriptors and reads the secret
bytes directly from your buffers.
