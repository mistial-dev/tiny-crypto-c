<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Establish a PIV secure messaging session in Rust

A reader first authenticates the card's public key. Then it checks a
16-byte confirmation value from the card to establish that both ends
derived the same session keys. Once that check passes, the reader can
protect a command and verify the corresponding reply.

This exercise replays the public synthetic P-256 transcript in
`tests/vectors/piv/synthetic/sm/p256.txt`. It uses the exact test
certificate and its expected public point as a trusted pair. You can
follow the state changes without a card or reader.

## Build the CS2 exercise

From the directory containing your `tiny-crypto-c` checkout, create a
sibling project.

```sh
cargo new piv-session
cd piv-session
cargo add --path ../tiny-crypto-c/bindings/rust/safe
```

Save the following as `crypto.toml` beside `Cargo.toml`. CS2 uses P-256,
SHA-256 and AES-128. For CS7, select `piv-sm-cs7` and use a matching
P-384 certificate and transcript. Its public point occupies 97 bytes
and its nonce occupies 24 bytes.

```toml
schema = 1
select = ["piv-sm-cs2"]
```

## Follow three handshakes

The first handshake ends when you drop it. The second receives a changed
confirmation value and returns to idle. The third accepts the published
value and completes two exchanges. The first authenticates empty payloads
with eight-byte tags. The second encrypts a GET DATA request and decrypts
the synthetic reply `PIV response`. Run both in order because each exchange
updates the session's authentication state.

**The deterministic entropy source and certificate pin below are only for
this synthetic test.** In an application, use a cryptographic random source
that fills the complete request with fresh bytes or reports an error.
Authenticate the received certificate against the approved signer and
the intended card identity.

Save this program in `src/main.rs`.

```rust
use tiny_crypto_rust::piv::secure_messaging::{
    ciphertext_size, Frame, PeerResponse, SessionStorage, State, Suite, Workspace,
};
use tiny_crypto_rust::{Entropy, EntropyError, Error};

const POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42,
    0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33,
    0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f,
    0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
    0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

const CERTIFICATE: [u8; 149] = [
    0x7f, 0x21, 0x81, 0x91, 0x5f, 0x29, 0x01, 0x80,
    0x42, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x5f, 0x20, 0x10, 0x00, 0x01, 0x02,
    0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x7f, 0x49, 0x4d,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x86, 0x41, 0x04, 0x6b, 0x17, 0xd1,
    0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6,
    0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d,
    0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
    0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42,
    0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
    0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33,
    0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
    0x68, 0x37, 0xbf, 0x51, 0xf5, 0x5f, 0x4c, 0x01,
    0x00, 0x5f, 0x37, 0x19, 0x30, 0x17, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x09, 0x00, 0x30, 0x06, 0x02,
    0x01, 0x01, 0x02, 0x01, 0x01,
];

struct TestScalarOne;

impl Entropy for TestScalarOne {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        output.fill(0);
        *output.last_mut().ok_or(EntropyError)? = 1;
        Ok(())
    }
}

fn main() -> Result<(), Error> {
    let mut storage = SessionStorage::new();
    let mut work = Workspace::new();
    let mut entropy = TestScalarOne;
    let host_id = [0; 8];
    let nonce = core::array::from_fn::<_, 16, _>(|i| i as u8);
    let confirmation = 0xaee83deaa036122a528b590ca31d6acf_u128.to_be_bytes();

    let start = storage.begin(Suite::Cs2, &host_id, &mut entropy, &mut work)?;
    assert_eq!(start.state()?, State::Establishing);
    assert_eq!(start.public_key().len(), 65);
    assert_eq!(start.public_key(), POINT);
    drop(start);
    assert_eq!(storage.state()?, State::Idle);

    let response = |cryptogram| PeerResponse {
        certificate: &CERTIFICATE,
        nonce: &nonce,
        cryptogram,
        card_control: 0,
    };
    let check_test_pin = |received: &[u8]| {
        if received == CERTIFICATE {
            Ok(POINT.as_slice())
        } else {
            Err(Error::Invalid)
        }
    };

    let mut changed = confirmation;
    changed[0] ^= 1;
    let start = storage.begin(Suite::Cs2, &host_id, &mut entropy, &mut work)?;
    let peer = response(&changed).authenticate_with(check_test_pin)?;
    assert!(matches!(start.finish(peer, &mut work), Err(Error::Invalid)));
    assert_eq!(storage.state()?, State::Idle);

    let start = storage.begin(Suite::Cs2, &host_id, &mut entropy, &mut work)?;
    let peer = response(&confirmation).authenticate_with(check_test_pin)?;
    let mut session = start.finish(peer, &mut work)?;
    assert_eq!(session.state()?, State::Ready);
    assert!(session.peer_matches(&CERTIFICATE).passed());

    let command = Frame {
        before: &[&[0x0c, 0x20, 0, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        after: &[],
    };
    let (ciphertext, pending) = session.protect(&[], command, &mut [], &mut work)?;
    assert!(ciphertext.is_empty());
    assert_eq!(pending.state()?, State::Pending);
    assert_eq!(pending.tag(), &0x79e37a04a87d44f7_u64.to_be_bytes());

    let reply = Frame {
        before: &[],
        after: &[&[0x99, 2, 0x90, 0]],
    };
    let tag = 0x0e3278169442f461_u64.to_be_bytes();
    let plaintext = pending.unprotect(&[], &tag, reply, &mut [], &mut work)?;
    assert!(plaintext.is_empty());
    assert_eq!(session.state()?, State::Ready);

    let get_data = Frame {
        before: &[
            &[0x0c, 0xcb, 0x3f, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0x87, 0x11, 1],
        ],
        after: &[&[0x97, 1, 0]],
    };
    let selector = [0x5c, 3, 0x5f, 0xc1, 2];
    let mut output = [0; 16];
    assert_eq!(ciphertext_size(selector.len())?, output.len());
    let (ciphertext, pending) = session.protect(&selector, get_data, &mut output, &mut work)?;
    assert_eq!(ciphertext, 0xc875f7fde5a705eba2c95cb058d366fe_u128.to_be_bytes());
    assert_eq!(pending.tag(), &0x046c5afef5357c58_u64.to_be_bytes());

    let reply = Frame {
        before: &[&[0x87, 0x11, 1]],
        after: &[&[0x99, 2, 0x90, 0]],
    };
    let encrypted = 0x08a9b55c84d3fd2722f3db0abdf6aa7c_u128.to_be_bytes();
    let tag = 0xc47f446576b5695c_u64.to_be_bytes();
    let plaintext = pending.unprotect(&encrypted, &tag, reply, &mut output, &mut work)?;
    assert_eq!(plaintext, b"PIV response");
    println!("{}", String::from_utf8_lossy(plaintext));
    assert_eq!(session.state()?, State::Ready);
    drop(session);
    assert_eq!(storage.state()?, State::Idle);
    Ok(())
}
```

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

A successful run finishes silently. The initial `04` in the host point
marks an uncompressed SEC 1 encoding. Its two 32-byte coordinates account
for the remaining 64 bytes. This synthetic transcript deliberately uses
the same point for both peers. In a real exchange, send your fresh host
point and obtain the card point through independent validation.

## Use a validated signer and a transport

Choose the [CVC verifier](/rust/piv-cvc/) for the negotiated suite. With
the matching verifier enabled, `Handshake::authenticate_response` checks
the card-verifiable certificate under a validated content signer and
confirms the session keys. Keep the exact certificate bytes from this
exchange. `peer_matches` compares them to the certificate already bound
to this session and returns a `Verdict`. Call `passed()` on it.

For a transport that uses the library's [APDU framing](/rust/apdu/), add
`piv-sm-link` and the selected suite. Select the PIV application, then
pass `piv::secure::SecureScratch`, the eight-byte host identifier, a fresh
entropy source and your validation and command callbacks to
`link.with_secure_messaging`. Run protected commands inside the command
callback. The session clears its keys when that callback ends.

## Supply your own framing

For a nonempty payload, reserve `ciphertext_size(plaintext.len())?`
bytes. Padding adds 1 to 16 bytes. The safe crate authenticates the
`before` slices, ciphertext and `after` slices in order. Pass each field
once. Reserve at least the received ciphertext length for plaintext.
Use the returned plaintext only after successful verification.
`Pending::unprotect` consumes the pending command. Every error closes the
session, including a short output buffer. If delivery is uncertain, drop
the pending command and start a fresh exchange.

In the [installed Rust host binding](/rust/operations/), create
`piv_sm::Session::new()?`. Pass `begin` the suite, host ID, a mutable
entropy callback and a public-key buffer sized with `suite.public_key_len()`.
The callback must return true only after filling every byte. Pass the
original `PeerResponse` and its independently authenticated public point
to `finish`. A confirmation mismatch returns `TC_FFI_AUTH` and ends the
exchange.

For each command call `protect` with the plaintext, a
`piv_sm::Frame { prefix, suffix }` and a separate ciphertext buffer.
The host authenticates `prefix || ciphertext || suffix` and returns
the ciphertext slice and an eight-byte tag. Call `unprotect` with the
response ciphertext, response frame, received tag and plaintext buffer.
A short output in the host binding returns `TC_FFI_LIMIT` and keeps the
session in `State::Pending`. Retry `unprotect` with the same response and
a larger buffer. A tag mismatch clears the session. Use `clear()` to abandon an
exchange explicitly. Dropping the host session also wipes its storage.
