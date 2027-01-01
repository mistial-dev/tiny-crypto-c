<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Use `tiny_crypto_rust::scp03` to establish a GlobalPlatform secure channel with typed host and card stages. Each stage owns the right to advance its session. Protecting a command returns a host waiting for a response. It can send the next command only after the exchange finishes.

## Set up a local exchange

The `scp03` Cargo feature includes both roles, S8 and S16, and all three AES key widths. From the directory containing your `tiny-crypto-c` checkout, create a sibling project.

```sh
cargo new local-scp03
cd local-scp03
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features scp03
```

## Authenticate both roles and check a protected reply

Save the program as `src/main.rs` and run `cargo run`. This in-memory test uses public AES-128 keys and fixed eight-byte challenges for a reproducible S8 transcript. Provision the keys and generate fresh challenges for a live channel.

The card returns `6e 3e 56 09 16 76 3f aa`. A separate host rejects a modified cryptogram. The valid host requests security level `0x33`, which protects commands and responses with encryption and a message authentication code (MAC).

```rust
use core::num::NonZeroU32;
use tiny_crypto_rust::{
    apdu::{Command, LengthFormat, Response, StatusWord},
    scp03::{Card, Challenges, Configuration, Host, SecurityLevel},
    Error, TransitionError,
};

fn main() -> Result<(), Error> {
    let enc = core::array::from_fn::<_, 16, _>(|i| i as u8);
    let mac = core::array::from_fn::<_, 16, _>(|i| 0x10 + i as u8);
    let config = Configuration {
        implementation: 0x60,
        encryption_key: &enc,
        mac_key: &mac,
    };
    let host_nonce = [0, 1, 2, 3, 4, 5, 6, 7];
    let card_nonce = [8, 9, 10, 11, 12, 13, 14, 15];
    let challenges = Challenges::s8(&host_nonce, &card_nonce);
    let mut card_storage = [0u64; 32];
    let mut host_storage = [0u64; 32];
    let mut proof = [0; 8];
    let (card, cryptogram) =
        Card::start(&mut card_storage, &config, challenges, &mut proof)?;
    let expected = [0x6e, 0x3e, 0x56, 0x09, 0x16, 0x76, 0x3f, 0xaa];
    assert_eq!(cryptogram, &expected);

    let mut rejected = [0u64; 32];
    let mut modified = expected;
    modified[0] ^= 1;
    assert!(matches!(
        Host::start(&mut rejected, &config, challenges, &modified),
        Err(Error::Invalid)
    ));
    assert_eq!(rejected, [0; 32]);

    let host = Host::start(&mut host_storage, &config, challenges, cryptogram)?;
    let mut auth = [0; 16];
    let (pending, command) = host.external_authenticate(
        0x84,
        SecurityLevel::CommandAndResponseEncryption,
        &mut auth,
    ).map_err(TransitionError::into_error)?;
    let mut encoded = [0; 21];
    let wire = command.encode_proprietary(LengthFormat::Short, &mut encoded)?;
    assert_eq!(&wire[..5], &[0x84, 0x82, 0x33, 0, 0x10]);
    let card = card
        .accept_external_authentication(&command)
        .map_err(TransitionError::into_error)?;
    let ok = StatusWord::from_bytes([0x90, 0]);
    let host = pending.finish(Response::from_parts(&[], ok))?;

    let query = Command::new(0xc7, 0xca, [0, 0])
        .with_data(b"query")
        .expecting(NonZeroU32::new(2).unwrap());
    let mut protected = [0; 32];
    let mut decoded = [0; 32];
    let (waiting, wire) = host.protect_command(&query, &mut protected).map_err(TransitionError::into_error)?;
    let (replying, received) = card.unprotect_command(&wire, &mut decoded).map_err(TransitionError::into_error)?;
    assert_eq!(received, query.expecting(NonZeroU32::new(24).unwrap()));
    assert_eq!(received.data(), b"query");

    let answer = Response::from_parts(&[1, 2], ok);
    let (card, wire) = replying.protect_response(answer, &mut protected).map_err(TransitionError::into_error)?;
    let (host, received) = waiting.unprotect_response(wire, &mut decoded).map_err(TransitionError::into_error)?;
    assert_eq!(received.data(), &[1, 2]);
    assert_eq!(received.status(), ok);

    drop(host);
    drop(card);
    assert_eq!(host_storage, [0; 32]);
    assert_eq!(card_storage, [0; 32]);
    Ok(())
}
```

## Follow the wire lengths

`encode_proprietary` preserves the class byte in the EXTERNAL AUTHENTICATE command. The card verifies the host cryptogram and MAC before the local example supplies `9000` to `finish`. A transport implementation must pass the actual card response.

The clear command header is `c7 ca 00 00`. The host requests two clear response bytes. With S8 and level `0x33`, those bytes occupy a 16-byte encrypted block plus an eight-byte MAC. The card sees an expected length of 24. The assertion compares the complete recovered command, including the adjusted length. The status word travels separately.

## Manage storage and retries

Use `storage_words(KeyWidth::Aes128)` to size the host and card storage buffers. Keep each role's storage separate. The session stages borrow these buffers and wipe them on drop. The protected and decoded message buffers can be reused after their borrowed views expire.

Query the current stage's capacity method before processing a message. `TransitionError::Buffer` returns the unchanged stage and required length. A caller that can resize its buffer can retry locally with that stage. `TransitionError::Rejected` also returns the unchanged stage, after a check that fails before any message is processed. `TransitionError::Failed` clears the session. After uncertain delivery, abandon the exchange instead of resending a command with stale state.

## Select other profiles

For a smaller SCP03 host, select `scp03-host`, `scp03-s8` and `scp03-aes128` in the [application manifest](/rust-reference/#application-builds). See [SCP03 primitives](/rust-scp03/#verify-a-card-cryptogram) for a caller-managed transcript. SCP01 and SCP02 use `scp_tdea`. SCP11 uses `HostHandshake` or `CardHandshake` and requires an authenticated peer identity. The [secure channel reference](/rust-reference/#secure-channels) lists the role-specific selectors.

## Check the binding

Run the local host and card tests from the repository root.

```sh
cargo test --locked -p tiny-crypto-rust --features scp03 --test scp03
```
