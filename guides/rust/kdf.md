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

## Derive a result that spans several blocks

What happens when a format asks for one byte more than the hash can
produce? Request 65 bytes. Even SHA-512 needs a second block. SHA-256
produces two complete 32-byte blocks and one byte from the third.
The library advances the counter and copies just the bytes you asked for.

Keep the Cargo features from the first program. Save these additional
selections as `crypto.toml` beside `Cargo.toml`. Three-key TDEA uses
manifest selectors. Include TDEA and SHA-1 only for existing formats.

```toml
schema = 1
select = [
  "sskdf-sha1", "sskdf-sha224", "sskdf-sha384", "sskdf-sha512",
  "kbkdf-hmac-sha1-counter", "kbkdf-hmac-sha1-feedback", "kbkdf-hmac-sha1-pipeline",
  "kbkdf-hmac-sha224-counter", "kbkdf-hmac-sha224-feedback", "kbkdf-hmac-sha224-pipeline",
  "kbkdf-hmac-sha384-counter", "kbkdf-hmac-sha384-feedback", "kbkdf-hmac-sha384-pipeline",
  "kbkdf-hmac-sha512-counter", "kbkdf-hmac-sha512-feedback", "kbkdf-hmac-sha512-pipeline",
  "kbkdf-cmac-aes256-counter", "kbkdf-cmac-aes256-feedback", "kbkdf-cmac-aes256-pipeline",
  "kbkdf-cmac-tdea3-counter", "kbkdf-cmac-tdea3-feedback", "kbkdf-cmac-tdea3-pipeline",
]
```

### Follow the first block

For SSKDF, keep the same secret and `v1`. The first 32 bytes of
`sskdf-sha256` will match the first line of the previous program.
The example also passes `v`, an empty field and `1` separately.
`FixedInfo` lets you borrow fields from different places in memory and
process them in order.

For KBKDF, the last four bytes of the fixed input now encode 520 bits
(`00 00 02 08`). Even the first block changes. This time all three modes
include a four-byte counter. Look at where the first value goes.

- **Counter** starts with `00 00 00 01`, followed by the fixed input.
- **Feedback** starts with the IV, then the counter, then the fixed
  input. For HMAC the example uses one digest's worth of zero bytes.
- **Double pipeline** starts with the MAC of the fixed input, then the
  counter, then the fixed input. For the next block, the first field
  becomes the MAC of the previous first field.

### Prepare the CMAC inputs

If a participant knows the derivation key and can choose part of the
input, they may be able to influence the derived key. The CMAC examples
follow [NIST SP 800-108 Rev. 1, sections 4.1–4.3 and 6.7](https://doi.org/10.6028/NIST.SP.800-108r1-upd1)
to address this risk.

Compute `K0`, the CMAC of the 13 fixed bytes, once per key. Calling
feedback mode with an empty IV and no counter gives exactly that MAC
in its first block. Ask for 16 bytes with AES and eight with TDEA.
Keep the encoded length at 520 bits throughout.

- In counter mode, append `K0` to the fixed input.
- In feedback mode, use `K0` as the IV and keep the counter.
- In double-pipeline mode, keep the counter and the original fixed input.

### Run all 26 derivations

Replace `src/main.rs` with this program. The macros repeat the same
checks for each Rust type. The example prints public test results only.
Keep real derived keys out of logs.

```rust
use tiny_crypto_rust::{
    kdf::{
        kbkdf::{
            fixed_input_into, Aes256Cmac, Counter, CounterPosition, CounterWidth,
            HmacSha1, HmacSha224, HmacSha256, HmacSha384, HmacSha512, Tdea3Cmac,
        },
        sskdf::{FixedInfo, Sha1, Sha224, Sha256, Sha384, Sha512},
    },
    Error,
};

fn show(label: &str, output: &[u8]) {
    print!("{label} ");
    for byte in output {
        print!("{byte:02x}");
    }
    println!();
}

fn main() -> Result<(), Error> {
    let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
    let mut output = [0; 65];
    let parts = [FixedInfo::new(b"v"), FixedInfo::new(&[]), FixedInfo::new(b"1")];
    macro_rules! single_step {
        ($hash:ident, $name:literal) => {{
            $hash::derive_into(&secret, b"v1", &mut output)?;
            let mut split = [0; 65];
            $hash::derive_parts_into(&secret, &parts, &mut split)?;
            assert_eq!(split, output);
            show($name, &output);
        }};
    }
    single_step!(Sha1, "sskdf-sha1");
    single_step!(Sha224, "sskdf-sha224");
    single_step!(Sha256, "sskdf-sha256");
    single_step!(Sha384, "sskdf-sha384");
    single_step!(Sha512, "sskdf-sha512");

    let mut storage = [0; 13];
    let fixed = fixed_input_into(b"record", b"v1", output.len(), &mut storage)?;
    assert_eq!(&fixed[9..], &[0, 0, 2, 8]);
    let counter = Counter {
        width: CounterWidth::Bits32,
        position: CounterPosition::AfterChainingValue,
    };
    macro_rules! modes {
        ($mac:ident, $name:literal, $key:expr, $after:expr, $iv:expr) => {{
            $mac::counter_into($key, counter.width, &[], $after, &mut output)?;
            show(concat!($name, "-counter"), &output);

            $mac::feedback_into($key, $iv, fixed, Some(counter), &mut output)?;
            show(concat!($name, "-feedback"), &output);

            $mac::pipeline_into($key, fixed, Some(counter), &mut output)?;
            show(concat!($name, "-pipeline"), &output);
        }};
    }
    modes!(HmacSha1, "hmac-sha1", &secret, fixed, &[0; 20]);
    modes!(HmacSha224, "hmac-sha224", &secret, fixed, &[0; 28]);
    modes!(HmacSha256, "hmac-sha256", &secret, fixed, &[0; 32]);
    modes!(HmacSha384, "hmac-sha384", &secret, fixed, &[0; 48]);
    modes!(HmacSha512, "hmac-sha512", &secret, fixed, &[0; 64]);

    macro_rules! cmac {
        ($mac:ident, $name:literal, $key:expr, $block:literal) => {{
            let mut after = [0; 13 + $block];
            let (prefix, k0) = after.split_at_mut(fixed.len());
            prefix.copy_from_slice(fixed);
            $mac::feedback_into($key, &[], fixed, None, k0)?;
            modes!($mac, $name, $key, &after, &after[fixed.len()..]);
            after.fill(0);
        }};
    }
    let tdea: [u8; 24] = core::array::from_fn(|i| i as u8);
    cmac!(Aes256Cmac, "aes256", &secret, 16);
    cmac!(Tdea3Cmac, "tdea3", &tdea, 8);
    output.fill(0);
    Ok(())
}
```

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

Each line has a name and 130 hexadecimal digits. Compare the first
32 hex digits of `aes256-feedback` and `aes256-pipeline`. They match
because both modes start with `K0`, the counter and the fixed input.
Their second blocks differ. Feedback reuses the first output block,
while double pipeline starts the second block with the MAC of `K0`.

If only the CMAC
counter results differ between implementations, check that the counter
comes first and that `K0` follows the encoded length. If feedback and
pipeline both differ, check that both sides put the counter immediately
after the chaining value.
