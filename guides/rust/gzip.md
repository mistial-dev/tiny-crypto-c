<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

A gzip file can contain several compressed streams, called members. Enable `gzip-decode` to decode them into a single buffer. Size the destination for the largest complete result your application accepts across all members. The decoder uses that same memory for DEFLATE history.

## Bound memory and work

This example accepts up to 4096 decoded bytes. Supply a work limit appropriate to your input and device. On a microcontroller, place the workspace and output in long-lived storage if a local allocation exceeds the stack budget.

Add the decoder to a Rust application.

```sh
cargo add tiny-crypto-rust@3.0.0 --features gzip-decode
```

Put this program in `src/main.rs` and run `cargo run`. Each member contains
the bytes of `abc`. The second call changes the second member’s checksum.
Check that the decoder clears the output even though the first member was valid.

```rust
use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

fn main() {
    let member = [
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 76, 74, 6, 0,
        194, 65, 36, 53, 3, 0, 0, 0,
    ];
    let mut compressed = [member, member].concat();
    let mut workspace = Workspace::new();
    let mut work = WorkBudget::new(100_000);
    let mut output = [0u8; 4096];
    let decoded = workspace.decode(&compressed, &mut output, &mut work).unwrap();
    assert_eq!(decoded, b"abcabc");

    let crc = compressed.len() - 8;
    compressed[crc] ^= 1;
    assert!(workspace.decode(&compressed, &mut output, &mut work).is_err());
    assert!(output.iter().all(|&byte| byte == 0));
}
```

## Use the decoded bytes

For a six-byte result, `decoded` contains exactly those six bytes. Passing the entire 4096-byte array to a parser would add trailing bytes. Its lifetime follows the output buffer, so the workspace can be reused for a different destination. A malformed member or exhausted limit clears the output. The decoder checks each member's CRC and original size. For a compressed certificate, follow decompression with [certificate validation](/rust/validation/).
