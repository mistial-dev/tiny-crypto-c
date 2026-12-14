<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# AES key wrap in Rust

Use `tiny_crypto_rust::keywrap` to store key material under a separate key-encryption key (KEK). AES-KW protects whole 8-byte units. AES-KWP also protects shorter keys and authenticates the original length. Both return a mutable slice containing just the bytes written.

## Set up the application

From the directory containing your `tiny-crypto-c` checkout, create a sibling Cargo project. This example uses a 16-byte KEK and enables both directions of both formats.

```sh
cargo new wrapped-key
cd wrapped-key
cargo add --path ../tiny-crypto-c/bindings/rust/safe \
  --features aes128-kw-wrap,aes128-kw-unwrap,aes128-kwp-wrap,aes128-kwp-unwrap
```

## Store and recover a 32-byte content key

Save this program as `src/main.rs` and run `cargo run`. The `record` array represents the bytes you would persist. On read, `recover` returns a slice borrowing the destination only after verification succeeds.

The program uses public test keys. It also checks the RFC 3394 section 4.1 example, a 13-byte KWP input, a modified record and an in-place round trip.

```rust
use tiny_crypto_rust::{keywrap::Aes128, Error};

fn store(kek: &Aes128, key: &[u8; 32]) -> Result<[u8; 40], Error> {
    let mut record = [0; 40];
    kek.wrap_into(key, &mut record)?;
    Ok(record)
}

fn recover<'a>(
    kek: &Aes128,
    record: &[u8; 40],
    output: &'a mut [u8; 32],
) -> Result<&'a mut [u8], Error> {
    kek.unwrap_into(record, output)
}

fn main() -> Result<(), Error> {
    let kek = Aes128::new(core::array::from_fn(|i| i as u8));
    let content_key = core::array::from_fn(|i| 0x80 + i as u8);
    let mut record = store(&kek, &content_key)?;
    let mut recovered = [0; 32];
    assert_eq!(recover(&kek, &record, &mut recovered)?, &content_key);

    record[0] ^= 1;
    assert_eq!(recover(&kek, &record, &mut recovered), Err(Error::Invalid));
    assert_eq!(recovered, [0; 32]);

    let key = 0x00112233445566778899aabbccddeeff_u128.to_be_bytes();
    let mut output = [0u8; 24];
    let expected = [
        0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
        0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
        0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
    ];
    let wrapped = kek.wrap_into(&key, &mut output)?;
    assert_eq!(wrapped, &expected);
    assert_eq!(kek.unwrap_into(wrapped, &mut recovered)?, &key);

    let short_key = &key[..13];
    let wrapped = kek.wrap_padded_into(short_key, &mut output)?;
    let expected = [
        0x4d, 0x59, 0x9c, 0xbe, 0x3a, 0xbe, 0x0c, 0x9f,
        0x59, 0xb9, 0x40, 0x77, 0xc7, 0x7d, 0x3d, 0x8b,
        0x0c, 0x86, 0x2b, 0xe0, 0xf7, 0xeb, 0x09, 0x3a,
    ];
    assert_eq!(wrapped, &expected);
    assert_eq!(kek.unwrap_padded_into(wrapped, &mut recovered)?, short_key);
    wrapped[0] ^= 1;
    assert_eq!(
        kek.unwrap_padded_into(wrapped, &mut recovered),
        Err(Error::Invalid)
    );
    assert_eq!(&recovered[..16], &[0; 16]);

    output[..13].copy_from_slice(short_key);
    let wrapped = kek.wrap_padded_in_place(&mut output, 13)?;
    assert_eq!(kek.unwrap_padded_in_place(wrapped)?, short_key);
    Ok(())
}
```

## Choose KW or KWP

Follow the format named by the protocol. KW (RFC 3394) accepts at least 16 bytes in multiples of eight. KWP (RFC 5649) accepts any nonempty key within its length limit. Even for an aligned key, the two formats use different integrity values. Reject an unexpected format instead of retrying the other one.

| Format | Separate buffers | One mutable buffer |
| --- | --- | --- |
| KW | `wrap_into`, `unwrap_into` | `wrap_in_place`, `unwrap_in_place` |
| KWP | `wrap_padded_into`, `unwrap_padded_into` | `wrap_padded_in_place`, `unwrap_padded_in_place` |

## Select the KEK and operations

The KEK type fixes the size of the key that protects the record. Rust checks its array length at compile time. The content key can have a different size, as in the 32-byte example.

| KEK type | Constructor input | Feature prefix |
| --- | --- | --- |
| `Aes128` | `[u8; 16]` | `aes128-` |
| `Aes192` | `[u8; 24]` | `aes192-` |
| `Aes256` | `[u8; 32]` | `aes256-` |

Append `kw-wrap`, `kw-unwrap`, `kwp-wrap` or `kwp-unwrap` for each required method pair. For example, a device that only receives AES-256 KWP records can select `aes256-kwp-unwrap`.

Keep the KEK secret and separate from the stored record. Dropping the key object wipes its owned bytes. An array passed to `new` can leave a copy in the caller. Clear caller-owned copies and recovered key material after use.

## Size the buffers

For `n` plaintext bytes, KW writes `n + 8` bytes. KWP rounds `n` up to a multiple of eight and adds eight. For variable input lengths, use `checked_next_multiple_of(8)` and `checked_add(8)` to detect arithmetic overflow before reserving space.

| Format | Key bytes | Wrapped bytes | Unwrap working space | Verified slice |
| --- | ---: | ---: | ---: | ---: |
| KW | 32 | 40 | 32 | 32 |
| KWP | 13 | 24 | 16 | 13 |
| KWP | 1 | 16 | 8 | 1 |

Both unwrap methods need the wrapped length minus eight bytes of working space. KWP verifies the zero padding and returns just the original key bytes. The bytes beyond the working space stay untouched. Keep the output private until the operation returns.

## Reuse one buffer

The `_into` methods borrow a shared input and a disjoint mutable output. For overlap, put the key at the start of one mutable slice, leave room for expansion, and pass its plaintext length to `wrap_in_place` or `wrap_padded_in_place`. Unwrap consumes the entire slice it receives. Pass the exact wrapped prefix returned by the previous call, even if the buffer has spare capacity.

## Handle failures

| Result | Meaning and output state |
| --- | --- |
| `Ok(bytes)` | The returned slice covers the wrapped record or the verified plaintext. |
| `Err(Error::Argument)` | The input length is invalid, including a claimed in-place key longer than its buffer. The destination is unchanged. |
| `Err(Error::Limit)` | The destination is too small or the calculated size exceeds `usize`. The destination is unchanged. |
| `Err(Error::Invalid)` | Unwrap rejected the integrity value, encoded length or padding. The working prefix is cleared. |

Propagate any other error. An unwrap failure after processing begins clears the working prefix. A cipher failure during wrap clears the wrapped output. Use the key only on success, since a length error can leave an earlier key in the buffer. Treat every failed unwrap as a rejected record and track failures per KEK.

## Run the Rust checks

From the repository root, run the four AES-128 known-answer tests for separate buffers, in-place operations, length checks and failure wiping.

```sh
cargo test --locked -p tiny-crypto-rust \
  --features aes128-kw-wrap,aes128-kw-unwrap,aes128-kwp-wrap,aes128-kwp-unwrap \
  --test known_answers keywrap128::
```

For NIST and Wycheproof vectors across all three widths, use the full profile and include the two corpus tests explicitly.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo test --locked -p tiny-crypto-rust --features full \
  --test aes_mode_vectors aes_kw_kwp_vectors -- --ignored
```
