# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Rust article bodies. Reuse the exact calls compiled for the short examples."""

from textwrap import indent

if __package__:
    from .topics import TOPICS
else:
    from topics import TOPICS


def _article(stem, body):
    _, _, call = TOPICS[stem]["rust"]
    block = body.strip().replace("    @call", indent(call, "    "))
    return block.replace("@call", call) + "\n"


GUIDES = {
    "apdu": _article("apdu", """
Use `apdu::Response::parse` when a transport gives you the raw response bytes, including the last two status bytes. Select `apdu-response` in the [application manifest](/rust-reference/#application-builds).

## Split data from status

This response contains one data byte followed by the status word `9000`. A successful parse means that the bytes could be split. Interpret the status according to the command you sent.

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let encoded = &[0x42, 0x90, 0x00];
    @call
    assert_eq!(response.data(), &[0x42]);
    assert_eq!(response.status().to_bytes(), [0x90, 0x00]);
    Ok(())
}
```

`response.data()` borrows the transport buffer. Finish reading it or copy the required bytes before issuing another command into that buffer. Select `apdu-status` for `StatusWord::classify`.

## Bound an exchange

For a multi-command exchange, select `apdu-channel` and implement `Transport`. Supply command scratch separately from the response buffer. The channel counts each GET RESPONSE against the transmission budget and clears its command scratch on drop. Use extended lengths only when the card supports them.
"""),
    "api": _article("api", """
Use the safe `tiny-crypto-rust` crate to call the C library from a `no_std` application. Cargo features determine which operations are available at compile time. The `sha256` feature enables both one-shot and streaming hashes.

## Return a fixed-size digest

The caller receives the digest by value. A failed hash leaves the function through `?` before a caller can use the result.

```rust
fn example() -> Result<[u8; 32], tiny_crypto_rust::Error> {
    @call
    Ok(digest)
}
```

For a streaming hash, construct `Sha256::new()?`, call `update` for each slice and consume the state with `finalize`. A finalized state cannot accept another chunk.

## Choose the memory model

Parsers often borrow their input. Keep it alive for the lifetime of the returned view. Operations ending in `_into` write into your mutable slice. For a variable-length result, use the returned prefix rather than the entire backing buffer. Signature verification may also need separate scratch space and a work budget.

Use the [application manifest](/rust-reference/#application-builds) to select just `sha256-oneshot` or `sha256-stream` and inspect the resolved feature list with `cargo tree -e features`.
"""),
    "cms": _article("cms", """
Select `cms-signed-data-der` to read a complete DER ContentInfo. The returned SignedData view borrows the original message. Keep those bytes unchanged until signature verification finishes.

## Read the envelope

Pass the encoded slice, `tlv::Limits`, caller-owned `Frames<N>` for nesting and a remaining work budget. For an explicitly permitted BER envelope, select `cms-signed-data-ber` and call `read_signed_data_ber` instead.

```rust
@call
```

## Check the signer

1. Select `cms-signers-der` to iterate the signer set with `cms::Signers::new`. Choose the signer your protocol requires.
2. With `cms-attributes-der`, call `read_signed_attributes` under the expected OID policy. Require `Ok(true)` from `check_content_digest` for the expected content type and digest.
3. Verify the two slices of `signature_input` in order. Preserve their original encoding.
4. Establish the signer's trust, purpose and revocation coverage before accepting the content.

For a combined decision, use [validation::Context](/rust/validation/) with the expected content type and attached or detached data.
"""),
    "crc": _article("crc", """
Enable the `crc32` Cargo feature for incremental checksums. Choose `Crc32` for the standard complemented result or `DesfireCrc32` when a DESFire frame requires the uncomplemented register.

## Check a known message

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let chunk = b"123456789";
    @call
    assert_eq!(checksum, 0xcbf4_3926);
    Ok(())
}
```

For fragmented input, create the register once and call `update` in wire order. Finalize after the last chunk. `Crc32::finalize` already applies the final complement. The DESFire result for the same bytes is `0x340b_c6d9`.

## Write the wire value

Use `checksum.to_le_bytes()` when a protocol transmits the least significant byte first. Include only the bytes covered by that protocol's checksum. Keep frame authentication separate from transmission error detection.
"""),
    "credential-validation": _article("credential-validation", """
Use `validation::Context` when the reader has retained certificate bytes and separate trust sources for card keys and signed objects. Select `piv-card-certificate-validation` plus `piv-certificate-profile` or `twic-certificate-profile` in a [validation build](/rust/validation/).

## Identify the card key

Build a `piv::card_certificate_validation::Request` for the selected application and slot. Slot 9E uses `Usage::CardAuthentication`. Slot 9A requires an authenticated CHUID GUID in `Usage::PivAuthentication`. For the PIV application on a TWIC card, choose `Request::twic_piv_authentication` explicitly.

```rust
@call
```

The report borrows the certificate DER. Retain that storage while matching the card identifiers and verifying key possession. The scratch workspace can serve subsequent checks.

## Compose the decision

Check a fresh proof against the accepted key. Validate the signed CHUID under content-signer trust and bind the Security Object to the accepted CHUID before comparing group digests. For TWIC, use the same authenticated [canceled card list](/rust/twic-ccl/) throughout the decision. Treat missing evidence for a required step as a failed check.
"""),
    "der": _article("der", """
Select `der-algorithm-identifier` in your [application manifest](/rust-reference/#application-builds). The reader expects one complete DER AlgorithmIdentifier sequence, including its tag and length.

## Read an algorithm identifier

These bytes encode the SHA-256 OID in a sequence with absent parameters. The parsed OID and any parameter element borrow the original slice.

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let encoded = &[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                    0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    @call
    assert_eq!(algorithm.oid, &encoded[4..]);
    assert_eq!(algorithm.parameters, None);
    Ok(())
}
```

Apply the parameter rules for the specific algorithm. An absent parameter and an encoded NULL have distinct encodings. Preserve the exact input when it contributes to a signature.

## Choose the right reader

Use `der-subject-public-key` for a complete SubjectPublicKeyInfo. For an IMPLICIT field carrying only the contents of a typed value, choose the matching `-contents` reader. Slicing away the outer tag of a normal DER value changes which reader is appropriate.
"""),
    "drbg": _article("drbg", """
Enable `drbg-hmac-sha256` to generate bytes with HMAC_DRBG. Implement `Entropy` for a platform source able to supply the required strength. Return an error if the source cannot fill the entire requested buffer.

## Generate a session key

```rust
use tiny_crypto_rust::{drbg::PredictionResistance, Entropy, Error};

fn fill_key(entropy: &mut impl Entropy, key: &mut [u8; 32]) -> Result<(), Error> {
    @call
    generator.generate(key, &[], PredictionResistance::Automatic)
}
```

The default constructor draws the nonce from the entropy source. The generator borrows the source through reseeds. Dropping the generator clears its internal state and releases the borrow. The caller owns the key buffer.

## Keep state across calls

For repeated requests, hold the generator in the enclosing scope. The default policy reseeds at the configured interval. To require a fresh reseed for a particular call, enable prediction resistance in `Options` and use `PredictionResistance::Required`. Propagate any generation error before consuming the destination.
"""),
    "ec": _article("ec", """
Enable `p256-ecdsa-verify-prehashed` for P-256 verification. Add `sha256` when the application also computes the digest. Hash exactly the bytes covered by your signed format.

## Verify a fixed-width signature

Use a provisioned, uncompressed SEC 1 public key and a 64-byte `r || s` signature. A DER sequence of integers needs decoding before this call. Allocate a `VerificationWorkspace` and a `WorkBudget` sized using the curve's `work_units`.

```rust
@call
```

Only a successful return authorizes the next step. Propagate invalid inputs, signature mismatches and exhausted budgets. The caller can reuse the workspace after the call.

## Run the signed payload example

From the repository root, run the example that accepts the original payload and rejects a one-byte change.

```sh
cargo run --locked -p tiny-crypto-rust --features sha256,p256-ecdsa-verify-prehashed --example p256-verify-link
```

For point addition and multiplication, select `p256-point-ops`. The full point is held in a `Secret`. Borrow it with `as_bytes()` while the owner remains alive.
"""),
    "examples": _article("examples", """
Start with an application beside your `tiny-crypto-c` checkout. The safe crate builds the selected native sources through Cargo.

```sh
cargo new digest-example
cd digest-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256
```

## Check SHA-256

Replace `src/main.rs` with this program and run `cargo run`. It compares a one-shot digest with the same input split across two updates.

```rust
use tiny_crypto_rust::{hash::Sha256, Error};

fn main() -> Result<(), Error> {
    @call
    let mut stream = Sha256::new()?;
    stream.update(b"a")?;
    stream.update(b"bc")?;
    assert_eq!(stream.finalize()?, digest);
    Ok(())
}
```

## Try a protocol example

The [AN10922 worked example](/rust/an10922/) derives an AES key and checks that invalid input preserves the output. The [P-256 verification example](/rust/ec/) tests a modified payload. For a device build, follow the [Pico instructions](/rust-testing/#run-aes-128-on-pico-or-pico-2).
"""),
    "fascn": _article("fascn", """
Select `fascn-read` in the [application manifest](/rust-reference/#application-builds). Pass the 25 encoded bytes of the FASC-N field, excluding the surrounding CHUID tag and length.

## Decode the fields

```rust
@call
let card_number = (fields.agency, fields.system, fields.credential);
```

`Fascn::decode` checks digits, parity, separators and checksum. It returns numeric fields by value. When displaying the tuple, pad the agency and system to four decimal digits each and the credential number to six. The tuple omits the other fields of the full identifier.

## Compare identifiers

Select `fascn-write` to encode a full `Fascn` with the required decimal widths, parity and checksum. For the three corresponding fields in a TWIC NEXGEN UUID, use `twic-uuid-match`. Verify the signed object carrying the identifier before using it in an access decision.
"""),
    "gzip": _article("gzip", """
Enable `gzip-decode` for the caller-owned decoder. Size the destination for the largest complete result your application accepts across all members. The decoder uses that same memory for DEFLATE history.

## Bound memory and work

This example accepts up to 4096 decoded bytes. Supply a work limit appropriate to your input and device. On a small MCU, place the workspace and output in long-lived storage if a local allocation exceeds the stack budget.

```rust
use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

let mut workspace = Workspace::new();
let mut work = WorkBudget::new(limit);
let mut output = [0u8; 4096];
@call
```

## Keep the verified slice

Read only `decoded`. Its lifetime follows the output buffer, so the workspace can be reused for a different destination. A malformed member or exhausted limit clears the output. The decoder checks each member's CRC and original size. For a compressed certificate, follow decompression with [certificate validation](/rust/validation/).
"""),
    "hkdf": _article("hkdf", """
Choose `hkdf-sha256-derive` to extract and expand one secret into a caller-owned key. The size of the mutable slice determines the output length. Use the salt, input key material and context bytes specified by your protocol.

## Derive one key

```rust
use tiny_crypto_rust::Error;

fn session_key(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32], Error> {
    let mut key = [0u8; 32];
    let output = &mut key[..];
    @call
    Ok(key)
}
```

The caller owns the returned key. Clear it after its last use. For a secret already split across buffers, use `derive_parts_into` with borrowed `InputPart` values to avoid concatenation.

## Derive several outputs

Enable `hkdf-sha256-extract` and `hkdf-sha256-expand` to extract once and call `expand_into` for each protocol-defined context. The extracted key clears its own storage on drop. Keep the different output keys in separate buffers.
"""),
    "lds": _article("lds", """
Use `lds-read` for a DER Logical Data Structure Security Object. `SecurityObject::read_der` expects the object itself. If the input still includes a BER OCTET STRING, choose `lds-read-content` and provide scratch to join fragmented content.

## Inspect the object

Configure `tlv::Limits` for the input size and nesting you accept. Supply `Frames<N>` and a work budget. The result borrows the original encoding, including the data group digests.

```rust
@call
```

## Verify a group

Authenticate the enclosing [CMS message](/rust/cms/) and bind each group number to the appropriate retained object. Select `lds-hash-find` to look up a digest or the matching `lds-hash-check-sha*` operation to hash ordered byte slices. Use the algorithm declared by the object under your policy. A matching group digest alone establishes neither the signer nor the origin of the message.
"""),
    "md5": _article("md5", """
Use `hash::Md5` for a legacy checksum supplied with an existing file format. Authenticate the download independently. For new signed data, follow the digest requirements of your signature scheme.

## Check a known digest

Select `md5-oneshot` in the [application manifest](/rust-reference/#application-builds). Pass the original bytes, preserving line endings and any trailing newline.

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let data = b"abc";
    @call
    assert_eq!(checksum, 0x900150983cd24fb0d6963f7d28e17f72_u128.to_be_bytes());
    Ok(())
}
```

## Process a file in chunks

Select `md5-stream` for a bounded input buffer. Create `Md5::new()?` once, pass the bytes actually read to each `update`, then call `finalize()?` at end of file. Finalization consumes the state and returns a 16-byte array. Propagate read failures before comparing a partial digest with a published value.
"""),
    "osdp-sc": _article("osdp-sc", """
Enable `osdp-sc`. Allocate one `SessionStorage` per channel. Choose `Key::Provisioned` with a 16-byte base key for a provisioned device. The public installation key belongs only in an explicitly authorized installation exchange.

## Establish a channel

For a controller, start `AcuChallenge` with fresh randomness, verify the peripheral cryptogram and call `AcuConfirmation::complete` with the initial response MAC. A peripheral starts `PdChallenge` and calls `complete` with the controller cryptogram. The resulting `Channel` exclusively borrows the session storage.

## Size and protect a frame

```rust
@call
```

The result includes padding and is zero for empty plaintext. Encode the frame prefix using that length. `Channel::seal` authenticates the exact prefix followed by the ciphertext and returns the ciphertext and four-byte tag. Keep the original frame for retransmission.

For `open`, provide space for the full ciphertext including padding. Handle `osdp_sc::Error` explicitly. Authentication failure clears the channel. Dropping the session clears its keys.
"""),
    "piv-card": _article("piv-card", """
Choose `piv-object-discovery` or `twic-object-discovery` to interpret a Discovery Object already read from the card. Keep the selected application and the expected card profile explicit.

## Read the Discovery Object

```rust
@call
```

Use the returned AID and PIN policy under the selected profile. For PIN reference selection from authenticated data, add `piv-object-discovery-pin-reference`. Reading the discovery bytes alone does not authenticate the card.

## Read from a live card

Build a link with your `Transport`, `LinkWorkspace`, command scratch and a transmission budget. Select `piv-select` and `piv-get-data` or their TWIC counterparts. Supply separate response storage for data that must survive a later command.

A `CardError::Status` carries a response from the card. A transport error can leave command delivery uncertain. Preserve that distinction before deciding whether another exchange is safe. Dropping the link clears its command scratch.
"""),
    "piv-card-check": _article("piv-card-check", """
The Rust example covers the certificate step of a card check. Retain the card's encoded certificate, the application profile and its slot. Build a `piv::card_certificate_validation::Request` and a [trust context](/rust/validation/).

## Check a retained certificate

Add `piv-card-certificate-validation` and either `piv-certificate-profile` or `twic-certificate-profile`. Choose `Usage::CardAuthentication` for slot 9E. Slot 9A needs the authenticated CHUID GUID.

```rust
@call
```

The path result and identifiers borrow the certificate. Keep the DER stable while comparing the identifiers against the authenticated inventory. A supplied leaf OCSP response can be checked with `validate_card_certificate_with_ocsp`. Maintain CRL coverage for the issuers.

## Check possession

Choose a proof capability matching the accepted public key, such as `piv-key-proof-ecdsa-p256`. `piv::key_proof::Policy::parameters` checks the key usage and selects parameters. Complete the fresh challenge and verify its response before treating possession as proven. Apply the remaining [credential checks](/rust/credential-validation/) to the same inventory.
"""),
    "piv-cvc": _article("piv-cvc", """
Select `piv-cvc-read` and the curve verifier matching the suite. CS2 uses `piv-cvc-verify-p256`. CS7 uses `piv-cvc-verify-p384`. Add `piv-cvc-verify-intermediate` for a chain containing an intermediate card-verifiable certificate.

## Establish signer trust

For a signer from object `5FC122`, decode its certificate with `piv-object-certificate-sm-signer-decode` and call `piv::cvc::authenticate_signer` under the expected profile and trust policy. Pass the accepted signer to `Chain::verify_authenticated`.

When your own policy has already validated the signer certificate, mark that decision explicitly for `Chain::verify`. This constructor relies on your prior validation.

```rust
@call
```

## Confirm the session

Keep the certificate and its DER alive while the signer borrows them. Provide the chain verifier with a `KeyWorkspace` and a signature callback. Use the verified card key for [secure messaging key confirmation](/rust/piv-sm/) before processing any protected data.
"""),
    "piv-sm": _article("piv-sm", """
Enable `piv-sm-link` and the selected suite, `piv-sm-cs2` or `piv-sm-cs7`. Set up a link with your transport and select the PIV application before starting the exchange.

## Scope the session to a closure

Build `piv::secure::SecureScratch` from caller-owned session storage, workspace and buffers. Supply the eight-byte host ID and a platform entropy source. The `validate` closure must authenticate the card-verifiable certificate and return the verified point. The `run` closure receives the protected link.

```rust
@call
```

The protected link stays inside the closure. Return owned application data or data borrowed from your own storage. The session clears its keys when the exchange ends. Propagate `CardError` before using the result.

## Manage framing separately

For applications that own the framing, `Handshake::authenticate_response` combines chain verification and key confirmation with a validated content signer. Match the [CVC verifier](/rust/piv-cvc/) to the negotiated suite. After session loss, establish a new session before sending further protected commands.
"""),
    "rsa": _article("rsa", """
Enable `rsa2048-pkcs1v15-verify-sha256` for RSA-2048 verification of a precomputed SHA-256 digest. Use a trusted public key, a 32-byte digest and a 256-byte signature. Preserve the signature's leading zero bytes.

## Verify one signature

Allocate the caller-owned scratch words and work budget for this verification mode. The call propagates a verification error with `?`. Only a successful return permits the application to use the signed data.

```rust
@call
```

## Reuse a public key

Choose `rsa2048-pkcs1v15-verify-prepared-sha256` for repeated checks. `PreparedPublicKey::prepare` borrows your cache and key bytes through the last use of the prepared key. Call `Sha256::verify_prepared` with the prepared mode's scratch and work sizes. Scratch can be reused immediately after verification.

Run the prepared-key rejection example from the repository root.

```sh
cargo run --locked -p tiny-crypto-rust --features rsa2048-pkcs1v15-verify-prepared-sha256 --example rsa-v15-prepared-link
```
"""),
    "scp": _article("scp", """
For an SCP03 channel, select `scp03` for both roles or combine `scp03-host` or `scp03-card` with the negotiated mode and AES key width in your [application manifest](/rust-reference/#application-builds).

## Verify the card

Applications that manage the transcript themselves can check the cryptogram with the derived command MAC key. Pass the host and card challenges from the same exchange. Use eight-byte values for S8 and sixteen-byte values for S16.

```rust
@call
```

Verify the expected implementation and key version before advancing to EXTERNAL AUTHENTICATE. The [SCP03 worked example](/rust-scp03/#verify-a-card-cryptogram) shows how to construct the challenge pair and derive the temporary session keys.

## Let the session track state

Use `scp03::Host::start` or `scp03::Card::start` for the complete exchange. Query the active stage for the output capacity it needs before processing a command or response. Keep separate storage for concurrent channels.

SCP01 and SCP02 use `scp_tdea`. Abort the active stage after uncertain delivery. SCP11 uses `HostHandshake` or `CardHandshake` and requires an authenticated peer identity. See the [secure channel reference](/rust-reference/#secure-channels) for role-specific selectors.
"""),
    "tlv": _article("tlv", """
Select `tlv-encode-iso7816` to write a definite-length card object. Pass the tag bytes and value separately. For a constructed object, the value contains its already encoded children.

## Write one element

```rust
fn main() -> Result<(), tiny_crypto_rust::Error> {
    let tag = &[0x53];
    let value = &[0x01, 0x02];
    let mut output = [0u8; 8];
    @call
    assert_eq!(encoded, &[0x53, 0x02, 0x01, 0x02]);
    Ok(())
}
```

Use `encoded_len` to size a buffer for variable-length input. Send the returned prefix, which borrows the destination. Bytes beyond it belong to the caller.

## Read a complete object

Select `tlv-read-iso7816` for `Iso7816::read`. A single read stops at the next sibling. When the protocol requires one object, compare the encoded element length with the entire input length. For nested data, bound depth and element count with `Limits` and use `Frames<N>` for traversal. In a streaming decoder, wait for `finish` to succeed before using collected values.
"""),
    "twic-barcode": _article("twic-barcode", """
Select `aamva-subfile` to look up a subfile in the ASCII payload of a decoded barcode. Supply the original payload, including delimiters. The two-letter designator is a fixed-size byte array.

## Distinguish absence from a parse failure

```rust
@call
```

After `?` propagates decoding failures, `None` means the requested subfile is absent. `Some(bytes)` borrows the complete subfile, including its designator and final carriage return. Select `aamva-field` for `find_field`. An empty field is `Some("")`, distinct from an absent field.

## Read a TWIC Privacy Key

The ID subfile above illustrates a general lookup. A TWIC Privacy Key uses subfile `ZT` and field `ZTA`. Select `twic-tpk-barcode` and use `credentials::twic::PrivacyKey::from_barcode` for the complete operation. The key clears its owned bytes when dropped. Clear the original barcode buffer separately once all borrowed views have expired.
"""),
    "twic-ccl": _article("twic-ccl", """
Select `twic-ccl-csv-lookup` to validate and search a complete canceled card list. The identifier is the encoded FASC-N. Set `max_records` to the largest publication your application will process.

## Look up membership

```rust
@call
```

A true result identifies a canceled credential. A false result establishes absence from this publication only. Propagate `twic_ccl::CclError` separately. Validate the download and use `twic-ccl-freshness` to enforce the publication floor and maximum age before accepting the list.

## Reuse an authenticated publication

For repeated lookups, choose `twic-ccl-index-memory` for a sorted packed image or `twic-ccl-index-source` for a `KeySource`. With `twic-ccl-snapshot`, prepare a candidate in a store with at least two caller-owned slots. Persist the accepted image and publication floor before publishing.

A reader becomes stale after replacement and retains its slot until dropped. Check for replacement before finishing an access decision.
"""),
    "validation": _article("validation", """
Use `validation::Context` to apply the same trust sources and verification policy to DER certificates and CMS messages. Keep the candidate certificates, configured anchors and CRL index alive while the context borrows them.

## Build a validation profile

Select `cms-validation`, `validation-workspace`, `x509-certificate-read` and `x509-trust-validate` together with your path source, CRL index and resolver. Add the algorithms required by the signer, such as `cms-signed-data-path-sha256` and `cms-verify-digest-sha256` for SHA-256. See [application builds](/rust-reference/#application-builds) for manifest selection.

## Check signed content

Construct a `SignedDataRequest` with the expected content type and attached or detached data. Provide a verifier for both original messages and prehashed digests. Pass the remaining signature budget through the entire operation.

```rust
@call
```

Inspect revocation coverage when policy allows optional evidence. Reuse the workspace after the call. For a certificate alone, use `context.validate_certificate` with the same policy.

## Scope compatibility settings

`context.with_compatibility` replaces the compatibility settings as a group. Start from `ValidationCompatibility::default()` and change only the documented choice for the source you are processing. CMS envelope encoding and signed attribute ordering are independent settings.
"""),
    "x509-crl": _article("x509-crl", """
Select `x509-crl-read` for DER certificate revocation lists. Supply `tlv::Limits`, a `Frames<N>` stack and a remaining work budget. The returned view borrows the original signed bytes and issuer fields.

## Read a list

```rust
@call
```

To decode the extension sequence, add `x509-crl-extensions` and pass an `OidWorkspace` to `read_crl_extensions`. Retain the original bytes through signature verification. Check the issuer's authorization, list freshness and scope before relying on a serial lookup.

## Index several lists

Enable `x509-crl-index` and supply one `RecordSlot` per CRL. `Index::push_der` takes certificate scratch and charges the work budget. `push_prepared` borrows a previously prepared list when that capability is enabled. Keep every backing record alive until the index is retired.

Use [held-path revocation](/rust/x509-revocation/) to apply the index under an explicit freshness and signer policy.
"""),
    "x509-crypto": _article("x509-crypto", """
Select `x509-certificate-read` to parse a certificate and `x509-signature-certificate` to check its signature. Preserve the original TBSCertificate bytes. The issuer argument is the issuer's public key.

## Supply a verifier

Pass a closure that checks the signature algorithm and key, performs the cryptographic verification and accounts for its work through the shared `SignatureBudget`.

```rust
@call
```

Use `x509-signature-native-message` for the library's message verifier. Enable the specific curve or RSA verification mode and digest that the certificate needs. `NativeVerifier` owns verification scratch, so size its storage for the algorithms in your profile.

## Handle prehashed input

For an existing digest, select `x509-signature-digest` and the matching `x509-signature-native-digest` operation. Preserve the digest algorithm and padding parameters when invoking the provider. A verified signature establishes the relationship to the supplied key. Apply [path validation](/rust/x509-path/) and revocation checks before trusting the certificate.
"""),
    "x509-ocsp": _article("x509-ocsp", """
Select `x509-ocsp-read` to inspect a DER response. Bound the input with `tlv::Limits`, nesting frames and a work budget. The fourth argument below permits at most one SingleResponse.

## Read and verify a response

```rust
@call
```

For an authenticated status, select `x509-ocsp-verify` and call `ResponseToVerify::verify` using the issuer from a validated path, `PathWorkspace`, a work budget and a signature verifier. Bind the response to the expected CertID and nonce. The verified result may borrow the responder certificate from the response or your candidate set.

## Resolve a delegated responder

`GoodPendingResponderRevocation` requires a separate revocation check for the delegate. Keep the responder certificate alive through that check. For nonce-free evidence on a held path, add `x509-revocation-ocsp` and the CRL resolver. Pass `HeldPath::check_revocation_with_ocsp` one response slot for each certificate in path order.
"""),
    "x509-path": _article("x509-path", """
Select `x509-path-validate` when the issuer order is known. Place the certificate issued by the trust anchor first and the target last. Pass the trusted anchor separately from the chain.

## Allocate path scratch

Choose a `PathCapacity` for your chain and policy limits. Use its `storage_len` result to reserve enough aligned storage before constructing the workspace.

```rust
@call
```

Use a mutable binding when passing the workspace to `x509::path::validate`. Supply the expected use, evaluation time and a verifier for the permitted algorithms. After validation, [check revocation](/rust/x509-revocation/) at the same evaluation time.

## Discover an unordered chain

Select `x509-path-discover` when you have candidate certificates and locally approved anchors. Wrap the anchors in `AnchorRecord` values. Pass both slices as a `CandidateSource` with `SearchWorkspace<N>` and the validation arena. Several candidate paths may consume the signature budget. Keep both workspaces and the source alive while reading the discovered path.
"""),
    "x509-revocation": _article("x509-revocation", """
Select `x509-crl-resolve`, `x509-crl-index` and the discovery operation for your certificate source. Use `revocation::discover` or `discover_from_source` to retain the accepted path in caller-owned `CertificateDer` slots. Reserve one slot per non-anchor certificate.

## Check the held path

Build a CRL index and set freshness, delta and signer policy in `revocation::Options`. Use the held path's time for signer validation. The scratch bundle borrows the validation and search arenas plus a `revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>`.

```rust
@call
```

The verifier receives original message bytes for DER evidence or digest input for prepared CRLs. Charge both to the shared signature budget.

## Interpret the result

Require `Decision::Good` for the whole path. `Decision::Revoked` identifies the affected member by zero-based position starting at the anchor-issued certificate. Missing coverage can surface as `Error::Unsupported`. Propagate that error instead of converting it to a successful check.
"""),
    "x509-store": _article("x509-store", """
Enable `x509-store-snapshot` for applications that replace trust sources while a validation is in progress. Pass at least two caller-owned `Slot` values to `Store::new`. Store candidate certificates and approved anchors separately in a `CandidateSource`.

## Hold one publication

```rust
@call
```

After `?` propagates failures, `None` means the store is empty. For `Some(reader)`, pass `reader.records()` to `x509::path::discover`. Keep the reader until all uses of the path finish. Dropping the last reader frees a retired slot for reuse.

## Replace the source

Authorize and persist the candidate before `Store::publish`. Supply the revision you approved. A stale revision or a full slot arena leaves the prior publication in place. Keep the backing record arrays and DER alive for the store's lifetime. Serialize operations on one thread.
"""),
    "x509-trust-anchors": _article("x509-trust-anchors", """
Choose the RFC 5914 representation in the [application manifest](/rust-reference/#application-builds). Use `x509-trust-anchor-certificate` for complete certificates, `x509-trust-anchor-tbs-certificate` for TBSCertificate records or `x509-trust-anchor-info` for TrustAnchorInfo.

## Read an anchor list

Supply a complete list, `tlv::Limits` and a `CertificateWorkspace`. Keep the workspace available to the iterator until the last entry has been checked.

```rust
@call
```

Consume the iterator to the end and propagate every entry error before publishing the list. Parsed records continue to borrow the DER after the iterator releases its workspace.

## Authorize anchors

With `x509-trust-anchor-from-certificate`, use `from_certificate_der` to normalize the controls from a single certificate. Apply the application's independent trust decision to each proposed anchor. Publish approved anchors separately from untrusted candidates in the [certificate store](/rust/x509-store/).
"""),
}
