<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Write an OCSP request and read a reply in Rust

The Online Certificate Status Protocol (OCSP) lets you ask a responder
about a particular certificate. Two questions matter when a reply arrives.
Did the responder process the request? If it did, what status did it
report for your certificate?

This example asks about serial number 7. The responder replies `tryLater`.
That reply contains only a protocol error. Your application still needs
revocation evidence before it can make a decision about the certificate.

## Encode a request and handle a busy responder

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project. The `full` feature includes both operations. A smaller build can
select `x509-ocsp-request` and `x509-ocsp-read`.

```sh
cargo new ocsp-example
cd ocsp-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program in `src/main.rs` and run `cargo run`. It uses two
placeholder hashes and a five-byte reply, so you can run it offline.
`encoded_size` measures the complete unsigned DER request. `encode`
returns the bytes to send.

```rust
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    x509::ocsp::{read_response, CertId, IssuerHashes, Request, Response, ResponseError},
    Error, WorkBudget,
};

fn main() -> Result<(), Error> {
    let request = Request {
        cert_id: CertId {
            issuer: IssuerHashes::Sha256 {
                name: &[0x11; 32],
                key: &[0x22; 32],
            },
            serial: &[7],
        },
        nonce: &[],
    };
    let mut output = vec![0u8; request.encoded_size()?];
    let encoded = request.encode(&mut output)?;
    assert_eq!(encoded.len(), 96);

    let reply = [0x30, 0x03, 0x0a, 0x01, 0x03];
    let limits = Limits {
        max_input: 256,
        max_value: 256,
        max_elements: 128,
        max_depth: 16,
    };
    let mut frames = Frames::<16>::new();
    let mut work = WorkBudget::new(10_000);
    let response = read_response(&reply, limits, &mut frames, 1, &mut work)?;
    assert_eq!(response, Response::Unsuccessful(ResponseError::TryLater));
    assert_eq!(
        read_response(&reply[..4], limits, &mut frames, 1, &mut work),
        Err(Error::Truncated)
    );
    println!("OCSP: {} request bytes, try later", encoded.len());
    Ok(())
}
```

The program prints `OCSP: 96 request bytes, try later`. The final `03`
in the reply carries the responder's status. Removing it leaves an
incomplete DER value, so the second call returns `Error::Truncated`.

The fourth argument to `read_response` limits the number of individual
certificate statuses to one. A larger reply can also exceed the byte,
element, nesting or work limits. Set those limits for the responses your
application accepts. The 256-byte example limit fits the short error
response. Signed replies can include certificates and need more space.

## Build the certificate identifier

Take the certificate being checked and the issuer from its
[validated path](/rust/x509-path/). Replace the three example fields
using the original [DER](/rust/der/) bytes.

| Field | Bytes to use |
| --- | --- |
| `name` | SHA-256 of the complete issuer Name from the certificate being checked, including the Name's tag and length. |
| `key` | SHA-256 of the issuer's public key BIT STRING payload. Skip the tag, length and unused-bit count. |
| `serial` | The certificate's positive INTEGER contents. Keep a leading zero when needed to preserve the sign. |

Use the same [hash](/rust/hash/) for both issuer fields. If your protocol
uses a nonce, generate 32 to 128 [random bytes](/rust/drbg/) and retain
them to check the reply. Supply `&[]` when omitting the nonce.

## Verify a signed reply

`Response::Basic` gives you the signed bytes and a sequence of individual
responses. Keep the reply buffer alive while those fields are borrowed.
A successful parse establishes the structure of the reply.

For an authenticated status, select `x509-ocsp-verify` and use
`ResponseToVerify::verify` with the issuer from the validated path, a
`PathWorkspace`, a work budget and a signature verifier. Match the
expected certificate identifier and nonce, check the responder's authority
and enforce freshness at the evaluation time.

`GoodPendingResponderRevocation` means you still need to check the
delegated responder's certificate. Keep its bytes alive through that
check. To apply nonce-free evidence to a held path, select
`x509-revocation-ocsp` and the [CRL resolver](/rust/x509-crl/). Pass
`HeldPath::check_revocation_with_ocsp` one response slot for each
certificate in path order.

## Use the installed host library

The [standalone Rust client](/rust/operations/) exposes `CertId`,
`IssuerHashes`, `Request` and `Response` in `x509_ocsp`. The request uses
the same `encoded_size` and `encode` methods. Call
`read_response(&reply, &mut limits, 1)?` with `ParseLimits`. The host
supplies the nesting frames and updates `limits.work` with the remaining
budget.
