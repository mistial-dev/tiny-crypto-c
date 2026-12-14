<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `tiny_crypto_rust::osdp_sc` for the cryptographic exchange between an access control unit (ACU) and peripheral device (PD). The application encodes frames, validates addresses and sequence numbers, enforces peer limits and handles transport errors.

## Build the two-role example

From the directory containing your `tiny-crypto-c` checkout, create a sibling application.

```sh
cargo new secure-frame
cd secure-frame
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features osdp-sc
```

Save this program as `src/main.rs` and run `cargo run`. The two endpoints exchange test proofs in memory. The PD rejects a short destination, then successfully retries with enough space for the padded ciphertext.

```rust
use tiny_crypto_rust::osdp_sc::{
    ciphertext_size, AcuChallenge, Error, Key, PdChallenge, SessionStorage,
};

fn main() -> Result<(), Error> {
    let key = Key::Provisioned(&[0x20; 16]);
    let acu_random = [1, 2, 3, 4, 5, 6, 7, 8];
    let pd_random = [9, 10, 11, 12, 13, 14, 15, 16];
    let mut acu_storage = SessionStorage::new();
    let mut pd_storage = SessionStorage::new();
    let acu = AcuChallenge::start(&mut acu_storage, key, &acu_random)?;
    let (pd, pd_proof) = PdChallenge::start(&mut pd_storage, key, &acu_random, &pd_random)?;
    let (acu, acu_proof) = acu.verify(&pd_random, &pd_proof)?;
    let (mut pd, initial_rmac) = pd.complete(&acu_proof)?;
    let mut acu = acu.complete(&initial_rmac)?;
    assert!(!acu.uses_installation_key());

    let data = [1, 2, 3];
    assert_eq!(ciphertext_size(data.len())?, 16);
    let prefix = [0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69];
    let mut ciphertext = [0; 16];
    let mut plaintext = [0xa5; 16];
    let (encrypted, tag) = acu.seal(&prefix, &data, &mut ciphertext)?;
    assert_eq!(
        pd.open(&prefix, encrypted, &tag, &mut plaintext[..15]),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(plaintext, [0xa5; 16]);
    let recovered = pd.open(&prefix, encrypted, &tag, &mut plaintext)?;
    assert_eq!(recovered, &data);
    Ok(())
}
```

## Provision the key and start the session

The example's key and random values are public test data. Provision each device with a unique 16-byte Secure Channel Base Key (SCBK). Generate independent unpredictable eight-byte random values on the ACU and PD. Provisioned mode rejects an all-zero key and the default installation key. Use `Key::Installation` only for an explicitly authorized installation.

Each endpoint exclusively borrows a `SessionStorage` until its session ends. The ACU verifies the PD cryptogram before sending its own. The PD verifies the ACU proof and returns the initial response MAC. The ACU verifies that message authentication code (MAC) before sending protected commands.

## Authenticate the exact frame prefix

Call `ciphertext_size` before encoding the frame length. Account for the four-byte tag and the selected link check. The example passes eight prefix bytes followed by 16 ciphertext bytes to the MAC. The link layer transmits the prefix, ciphertext, tag and link check in the required order.

For a command or reply without a DATA field, choose SCS_15 or SCS_16 and pass empty plaintext. The authenticated bytes all belong in the prefix. Retain the serialized frame for retransmission. Sealing a second time advances the cryptographic chain.

## Handle failures

`osdp_sc::Error` is specific to this module. `Argument` indicates an invalid input. `BufferTooSmall` preserves the stage for a local retry. `State` means the operation cannot run in the current phase. `Authentication` clears the channel. Start a fresh handshake after an authentication failure or loss of synchronization. Dropping a session clears its key material.

## Run the Rust tests

From the repository root, run the host tests for authenticated prefixes, short buffers, changed tags, mismatched keys and modified handshake proofs.

```sh
cargo test --locked -p tiny-crypto-rust --features osdp-sc --test osdp_sc
```
