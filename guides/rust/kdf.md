<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Derive a record key

Suppose two devices share a secret and need the same 32-byte record key.
The format tells you which derivation to use. A mismatch in the method,
the order of fields or the units of a length produces different keys.

- **Single-step derivation (SSKDF)** takes the shared secret and extra
  information specified by the protocol. Here SHA-256 hashes a four-byte
  counter starting at one, then the secret, then the ASCII bytes of `v1`.
- **Key-based derivation (KBKDF)** starts with a key already suitable for
  a message authentication code. Here we use [HMAC-SHA-256](/rust/mac/)
  with the label `record` and the context `v1`.

## Encode the purpose and length

The KBKDF helper takes a **byte count** of 32. It writes the length in
**bits**, so the last four bytes encode 256. The 13 bytes of fixed input
are `72 65 63 6f 72 64` (record), `00` (separator), `76 31` (v1), and
`00 00 01 00` (length). Rebuild this input if you change the output size.

The three KBKDF modes differ in what goes before those bytes.

1. **Counter** puts the first counter value `00 00 00 01` at the front.
2. **Feedback** starts with a 32-byte initialization vector (IV). An
   additional block would use the previous output block in its place.
3. **Double pipeline** first computes an HMAC of the fixed input. It
   prefixes that result to the fixed input and computes a second HMAC.

The last two examples omit the optional counter. Both devices must agree
on its presence, width and position.

## Check four results

The test uses public bytes `00` through `1f` for both input roles so the
effect of each method is visible. It uses an all-zero test IV. Print
only these public test results. In an application use the secret, IV and
method your protocol specifies and erase key material after use.

Enable the four operations and the fixed input helper in the
[safe crate](/rust/examples/). The slice returned by `fixed_input_into`
borrows the part of the buffer the helper wrote.

```sh
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sskdf-sha256,kbkdf-fixed-input,kbkdf-hmac-sha256-counter,kbkdf-hmac-sha256-feedback,kbkdf-hmac-sha256-pipeline
```

```rust
use tiny_crypto_rust::{Error, kdf::{sskdf, kbkdf::{CounterWidth, HmacSha256, fixed_input_into}}};

fn show(key: &[u8]) {
    for byte in key {
        print!("{byte:02x}");
    }
    println!();
}

fn main() -> Result<(), Error> {
    let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
    let mut out = [0; 32];
    sskdf::Sha256::derive_into(&secret, b"v1", &mut out)?;
    show(&out);
    let mut storage = [0; 13];
    let fixed = fixed_input_into(b"record", b"v1", out.len(), &mut storage)?;
    HmacSha256::counter_into(&secret, CounterWidth::Bits32, &[], fixed, &mut out)?;
    show(&out);
    HmacSha256::feedback_into(&secret, &[0; 32], fixed, None, &mut out)?;
    show(&out);
    HmacSha256::pipeline_into(&secret, fixed, None, &mut out)?;
    show(&out);
    out.fill(0);
    Ok(())
}
```

The lines are SSKDF, counter, feedback and double pipeline, in that order.

```text
b0f2f3c75f3d1ba73c52f0e598fac243269d1098c15e2a502ef8704dc8cd5e04
560680ec2f5add92882e40250841e2a03552e179ae2edc78bea1051f49a30396
5eebc7fa04241ea94d43decd6e154a827d5454ef494cd84875bd03bfce4f1db9
762399daaffb41147eec29497f97178f5fb77155e95490de6a4443fd7fc83c46
```

If the first line matches and all three KBKDF lines differ, compare the
13 fixed bytes first. Check for an extra string terminator or a length
encoded in bytes. If only feedback differs, compare the IV.

For password input see [PBKDF2](/rust/pbkdf2/). For a protocol with
separate extraction and expansion stages see [HKDF](/rust/hkdf/).
