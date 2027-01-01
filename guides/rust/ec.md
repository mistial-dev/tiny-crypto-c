<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Elliptic curves in Rust

A P-256 public key represents a point with two coordinates, X and Y.
You need both coordinates to verify a signature or add two points.
When two peers use elliptic curve Diffie-Hellman (ECDH) to agree on a
secret, each peer keeps only the X coordinate of the shared point.
The second program shows exactly which bytes survive that step.

From the directory containing the `tiny-crypto-c` checkout, create a sibling project.

```sh
cargo new point-check
cd point-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256,p256-ecdsa-verify-prehashed,p256-derive-public-key,p256-validate-public-key,p256-ecdh,p256-point-ops
```

Replace `src/main.rs` with one program at a time and run `cargo run`.
Both programs use public test data.

## Verify a signature and reject a changed digest

The signer in [RFC 6979 Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5)
signed the six bytes of `sample` using ECDSA with SHA-256. A trailing newline
changes the [hash](/rust/hash/). If your input already contains the digest,
pass it directly to `verify_prehashed`. Hashing it again changes the value.

The first byte of an uncompressed SEC 1 public key is `04`. The next 32 bytes
encode X and the final 32 encode Y. The signature holds two different
integers, `r` and `s`, each 32 bytes in big-endian order. If you receive
a [DER](/rust/der/) sequence, decode both positive integers, check that each
fits in 32 bytes, and pad each on the left with zeros to reach that width.

```rust
use tiny_crypto_rust::ec::{p256, Operation, VerificationWorkspace, WorkBudget};
use tiny_crypto_rust::{hash::Sha256, Error};

const PUBLIC_KEY: [u8; 65] = [
    0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d,
    0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
    0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa,
    0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f,
    0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc,
    0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc,
    0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f,
    0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22,
    0x99,
];

const SIGNATURE: [u8; 64] = [
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd,
    0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91,
    0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41,
    0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06,
    0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
];

fn main() -> Result<(), Error> {
    let key = p256::PublicKey::from_sec1(PUBLIC_KEY)?;
    let mut digest = Sha256::digest(b"sample")?;
    let cost = p256::work_units(Operation::VerifyPrehashed).ok_or(Error::Unsupported)?;
    let mut workspace = VerificationWorkspace::new();
    let mut budget = WorkBudget::new(cost);

    p256::verify_prehashed(&key, &digest, &SIGNATURE, &mut workspace, &mut budget)?;
    assert_eq!(budget.remaining(), 0);
    assert_eq!(
        p256::verify_prehashed(&key, &digest, &SIGNATURE, &mut workspace, &mut budget),
        Err(Error::Limit)
    );

    digest[0] ^= 1;
    let mut second = WorkBudget::new(cost);
    assert_eq!(
        p256::verify_prehashed(&key, &digest, &SIGNATURE, &mut workspace, &mut second),
        Err(Error::Invalid)
    );
    Ok(())
}
```

Why give the changed digest a fresh budget? Each verification spends work
units. The second call returns `Error::Limit` even with a valid signature.
The third call has enough work to check the changed digest and rejects it.
You can reuse the same scratch space for all three calls.

A successful verification ties the message to the supplied key. Check that
your application trusts that key for this purpose before accepting the message.

## Derive public keys and compute the same point three ways

P-256 defines a starting point called G. Multiplying G by a private integer
(the scalar) gives its public key. Pick 1 and 2 for this exercise so the
public keys are G and 2G. These values make the arithmetic easy to follow
and give anyone reading the example the private keys. Use independently
generated secret scalars in a real exchange.

The program checks the public key for 2 against a known point, adds G to
itself, then multiplies G by 2. Finally, each peer combines its own private
scalar with the other peer's public key. Both reach the same point because
1 × (2G) equals 2 × G.

```rust
use tiny_crypto_rust::ec::{p256, KeyWorkspace, Operation, WorkBudget};
use tiny_crypto_rust::Error;

const TWO_G: [u8; 65] = [
    0x04, 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f,
    0x7e, 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a,
    0xc3, 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b,
    0x35, 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99,
    0x78, 0x07, 0x77, 0x55, 0x10, 0xdb, 0x8e, 0xd0,
    0x40, 0x29, 0x3d, 0x9a, 0xc6, 0x9f, 0x74, 0x30,
    0xdb, 0xba, 0x7d, 0xad, 0xe6, 0x3c, 0xe9, 0x82,
    0x29, 0x9e, 0x04, 0xb7, 0x9d, 0x22, 0x78, 0x73,
    0xd1,
];

fn scalar(value: u8) -> p256::PrivateKey {
    let mut bytes = [0; 32];
    bytes[31] = value;
    p256::PrivateKey::from_bytes(&bytes)
}

fn main() -> Result<(), Error> {
    let operations = [
        Operation::DerivePublicKey,
        Operation::DerivePublicKey,
        Operation::ValidatePublicKey,
        Operation::PointAdd,
        Operation::PointMultiply,
        Operation::Agree,
        Operation::Agree,
    ];
    let mut total = 0usize;
    for op in operations {
        let cost = p256::work_units(op).ok_or(Error::Unsupported)?;
        total = total.checked_add(cost).ok_or(Error::Limit)?;
    }
    let mut budget = WorkBudget::new(total);
    let mut workspace = KeyWorkspace::new();

    let one = scalar(1);
    let two = scalar(2);
    let g = p256::derive_public_key(&one, &mut workspace, &mut budget)?;
    let doubled = p256::derive_public_key(&two, &mut workspace, &mut budget)?;
    assert_eq!(doubled.as_sec1(), &TWO_G);

    let peer = p256::PublicKey::from_sec1(TWO_G)?;
    p256::validate_public_key(&peer, &mut workspace, &mut budget)?;
    let sum = p256::point_add(g.as_sec1(), g.as_sec1(), &mut workspace, &mut budget)?;
    let product = p256::point_multiply(&two, g.as_sec1(), &mut workspace, &mut budget)?;
    assert_eq!(sum.as_bytes(), &TWO_G);
    assert_eq!(product.as_bytes(), &TWO_G);

    let left = p256::agree(&one, &peer, &mut workspace, &mut budget)?;
    let right = p256::agree(&two, &g, &mut workspace, &mut budget)?;
    assert_eq!(left.as_bytes(), right.as_bytes());
    assert_eq!(&left.as_bytes()[..], &TWO_G[1..33]);
    assert_eq!(budget.remaining(), 0);
    Ok(())
}
```

`from_sec1` checks the encoding prefix. Use `validate_public_key` to check
that the coordinates describe a valid point. Your protocol must also
authenticate the peer's key.

The final slice skips the prefix and takes the next 32 bytes. Feed those
ECDH bytes into the key derivation step your protocol specifies, such as
[HKDF](/rust/hkdf/). For calculations that need Y as well, use
`point_multiply`. The point and agreement operations return a `Secret`.
Borrow its bytes with `as_bytes()`. Dropping the owner clears its storage.
Any copies you make have their own lifetime.

## Use the installed host library

With the [Rust host binding](/rustdoc/tiny_crypto_host/), check
`ffi::layouts_match()` before calling the installed library. The
`asymmetric` module exposes `Curve::P256.verify_ecdsa` for the digest and
fixed-width signature in the first exercise.

For the second exercise, create one reusable context with
`Curve::P256.points()?`. Check `point_work` for each `PointOperation` you
need. A build can support ECDH even when it leaves out point addition.
Add the costs with `checked_add` and pass the same mutable `u32` counter
to every call. A rejected point can still consume work.

Call `derive_public_key`, `add` or `multiply` with a 65-byte output buffer.
The returned slice borrows that buffer. Call `validate_public_key` to check
a key on its own. For ECDH, `agree` already validates the peer point and
returns a `SharedSecret`. Its `as_bytes()` method borrows the 32-byte X
coordinate. Dropping the owner wipes that allocation. You still own the
private scalar and any copies of the secret. The `Points` example in the
host API reference runs this exchange with the same two test scalars.
