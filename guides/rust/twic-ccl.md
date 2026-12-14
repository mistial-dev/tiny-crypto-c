<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `twic-ccl-csv-lookup` to validate and search a complete canceled card list. The lookup key is the 25-byte FASC-N. Set the record bound according to the largest publication your application will process.

## Look up membership

Replace `src/main.rs` in the `twic-check` project above and run `cargo run`. The synthetic publication has one canceled identifier. The last assertion checks that a malformed second row invalidates the whole list, even if the first row matches.

```rust
use tiny_crypto_rust::{
    twic_ccl::{contains, CclError},
    Error,
};

fn main() -> Result<(), CclError> {
    let csv = b"ababababababababababababababababababababababababab,29Feb2024\n";
    let listed = [0xab; 25];
    assert!(contains(csv, &listed, 1)?);
    assert!(!contains(csv, &[0x10; 25], 1)?);
    assert_eq!(contains(csv, &listed, 0), Err(CclError::Library(Error::Limit)));
    let mut malformed = csv.to_vec();
    malformed.extend_from_slice(b"invalid\n");
    assert_eq!(
        contains(&malformed, &listed, 2),
        Err(CclError::Library(Error::Invalid))
    );
    Ok(())
}
```

`Ok(true)` identifies a canceled credential. `Ok(false)` establishes absence from this publication only. Propagate `CclError` separately. Authenticate the download before accepting the list. Reject a publication older than the latest one you accepted (the publication floor), or one that exceeds the maximum age.

## Reuse an authenticated publication

For repeated lookups, prepare a candidate in a `SnapshotStore` with at least two caller-owned slots. Authenticate the packed bytes together with their metadata. Persist the accepted image and publication floor before publishing. A reader becomes stale after replacement and retains its slot until dropped. Check for replacement before finishing an access decision.

Run the binding tests for row parsing, incremental loading, indexed lookup and snapshot handling from the repository root.

```sh
cargo test --locked -p tiny-crypto-rust --features full --test twic_ccl
```
