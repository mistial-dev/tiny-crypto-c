<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `tiny_crypto_rust::checksum` to compute a frame checksum as bytes arrive. Each type selects the starting value and the final operation, such as flipping all the bits. Choose `Crc32` for IEEE CRC-32 and `DesfireCrc32` for MIFARE DESFire. ISO/IEC 14443-3 uses `CrcA` for CRC_A and `CrcB` for CRC_B.

## Enable the checksum types

The `crc16` feature supplies `CrcA` and `CrcB`. The `crc32` feature supplies `Crc32` and `DesfireCrc32`. From the directory containing your `tiny-crypto-c` checkout, create a project with both widths.

```sh
cargo new frame-check
cd frame-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features crc16,crc32
```

## Check all four profiles in two chunks

Save the following as `src/main.rs` and run `cargo run`. The program feeds `123456789` to each register in two calls, then appends CRC_A to a frame in place and checks what happens when the buffer is too short.

```rust
use tiny_crypto_rust::{
    checksum::{Crc32, CrcA, CrcB, DesfireCrc32},
    Error,
};

fn append_crc_a(frame: &mut [u8], used: usize) -> Result<&mut [u8], Error> {
    let end = used.checked_add(2).ok_or(Error::Limit)?;
    let record = frame.get_mut(..end).ok_or(Error::Limit)?;
    let (payload, trailer) = record.split_at_mut(used);
    let mut crc = CrcA::new();
    crc.update(payload)?;
    trailer.copy_from_slice(&crc.finalize().to_le_bytes());
    Ok(record)
}

fn main() -> Result<(), Error> {
    let mut ieee = Crc32::new();
    let mut desfire = DesfireCrc32::new();
    let mut a = CrcA::new();
    let mut b = CrcB::new();
    let message = b"123456789";
    for chunk in [&message[..4], &message[4..]] {
        ieee.update(chunk)?;
        desfire.update(chunk)?;
        a.update(chunk)?;
        b.update(chunk)?;
    }
    assert_eq!(ieee.finalize(), 0xcbf4_3926);
    assert_eq!(desfire.finalize(), 0x340b_c6d9);
    assert_eq!(a.finalize(), 0xbf05);
    assert_eq!(b.finalize(), 0x906e);

    let mut frame = [0u8; 11];
    frame[..9].copy_from_slice(message);
    let before = frame;
    assert_eq!(append_crc_a(&mut frame[..10], 9), Err(Error::Limit));
    assert_eq!(frame, before);
    let record = append_crc_a(&mut frame, 9)?;
    assert_eq!(&record[9..], &[0x05, 0xbf]);
    Ok(())
}
```

## Handle errors and wire order

Create a new register for each frame with `new` or `default`. Each `update` borrows the input for one call and returns `Result<(), Error>`. Propagate any error before publishing a checksum. The example's `append_crc_a` returns `Error::Limit` before writing if the length overflows or two trailer bytes would exceed the buffer.

`finalize` consumes the register and returns a `u16` or `u32`. Both `Crc32` and `CrcB` apply the final complement internally. Use `to_le_bytes()` for CRC_A, CRC_B and DESFire CRC-32. In the example, the value `0xbf05` goes on the wire as `05 bf`.

## Check the Rust binding

From the repository root, run the two known-answer tests that cover all four types.

```sh
cargo test --locked -p tiny-crypto-rust --features crc16,crc32 --test known_answers crc
```
