<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Set a work limit for PBKDF2

A file header tells you how to derive a key from a password. It includes a
salt, an iteration count and a key length. Before you spend time deriving
the key, check how much work the file asks for.

PBKDF2 with HMAC-SHA-256 produces 32 bytes per block. A request for **33
bytes** needs a second block for the last byte. At 10 iterations per block,
that costs 20 HMAC calls. Try a budget of 19 first, then 20 with the same
inputs. The second call should produce the following 33 bytes.

```text
23ce86ad987b9b90be014d07a1a1f076af0ca77a7028a175a8b03d23cd40bf124f
```

## Check both sides of the limit

These public test inputs use a small iteration count so you can check
the arithmetic. The password is the seven ASCII bytes of `example`.
The salt is 16 copies of the byte `0x51`.

Enable the SHA-256 variant in the [safe Rust crate](/rust/examples/).
`NonZeroU32` ensures the iteration count is positive. The second number
passed after the salt is your HMAC budget.

```sh
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features pbkdf2-sha256
```

```rust
use core::num::NonZeroU32;
use tiny_crypto_rust::{kdf::pbkdf2::Sha256, Error};

fn main() -> Result<(), Error> {
    let iterations = NonZeroU32::new(10).unwrap();
    let salt = [0x51; 16];
    let mut output = [0xa5; 33];
    assert_eq!(
        Sha256::derive_into(b"example", &salt, iterations, 19, &mut output),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 33]);
    Sha256::derive_into(b"example", &salt, iterations, 20, &mut output)?;
    for byte in &output {
        print!("{byte:02x}");
    }
    println!();
    output.fill(0);
    Ok(())
}
```

## Read a file safely

Set a maximum HMAC budget in your application. Computing the budget from
the file's iteration count would let the file choose the limit. Check the
salt, password and requested key lengths before allocating memory. Also
enforce your minimum iteration policy when creating new records.

Only print derived bytes for public test inputs. A successful derivation
gives you key bytes even for a wrong password. Use the file format's
[authentication check](/rust/aead/) before using the decrypted content.
If the input is already a shared secret, check whether the format calls for
[HKDF](/rust/hkdf/) instead.
