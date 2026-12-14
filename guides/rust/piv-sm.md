<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `piv-sm-link` and the selected suite, `piv-sm-cs2` or `piv-sm-cs7`. Set up a link with your transport and select the PIV application before starting the exchange.

## Run commands while the session holds its keys

Build `piv::secure::SecureScratch` from caller-owned session storage, workspace and buffers. Supply the eight-byte host ID and a platform entropy source. The `validate` closure must authenticate the card-verifiable certificate and return the verified point. The `run` closure receives the protected link.

```rust
let result = link.with_secure_messaging(
    suite, &host_id, &mut entropy, scratch, validate, run,
)?;
```

Call the protected link from `run`. Returning from `run` ends your access to that link. Return owned application data or data borrowed from your own storage. The session clears its keys when the exchange ends. Propagate `CardError` before using the result.

## Manage framing separately

For applications that own the framing, `Handshake::authenticate_response` combines chain verification and key confirmation with a validated content signer. Match the [CVC verifier](/rust/piv-cvc/) to the negotiated suite. After session loss, establish a new session before sending further protected commands.
