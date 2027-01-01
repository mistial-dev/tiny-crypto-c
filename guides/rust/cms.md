<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the content of a CMS message in Rust

A Cryptographic Message Syntax (CMS) `SignedData` message can carry both
a document and a signer's description of it. In this example the document
is just three bytes, `abc`. The signer's attributes say what kind of data
to expect and give its SHA-256 digest. Change the last byte to `d` and
the comparison should fail.

The example uses a synthetic message with a one-byte placeholder signature.
A digest match tells you the document agrees with the attributes. Someone
could replace both. Verify the signature and establish trust in the signer
before accepting the document.

## Read the signer and check the attached content

The 176-byte sample contains the entire `ContentInfo` wrapper. This example
requires one signer, attached content of type `id-data` and SHA-256. The
expected type comes from those requirements. Its nine bytes encode the
identifier `1.2.840.113549.1.7.1` without the tag and length.

From the directory containing the `tiny-crypto-c` checkout, create a
sibling project. Save the program below as `src/main.rs` and run `cargo run`.

```sh
cargo new check-cms
cd check-cms
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

```rust
use tiny_crypto_rust::{
    cms::{self, AttributeEncoding, AttributePolicy, EnvelopeEncoding, OtherAttributes, Signers},
    tlv::{Frames, Limits},
    DigestAlgorithm, Error, WorkBudget,
};

fn main() -> Result<(), Error> {
    let encoded = [
        0x30, 0x81, 0xad, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x07, 0x02, 0xa0, 0x81, 0x9f, 0x30, 0x81, 0x9c, 0x02, 0x01, 0x03, 0x31,
        0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x30, 0x12, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x01, 0xa0, 0x05, 0x04, 0x03, 0x61, 0x62, 0x63, 0x31, 0x74,
        0x30, 0x72, 0x02, 0x01, 0x03, 0x80, 0x01, 0x41, 0x30, 0x0b, 0x06, 0x09,
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0xa0, 0x4b, 0x30,
        0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
        0x31, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x01, 0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01,
        0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03,
        0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0x78,
    ];
    let expected = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    let limits = Limits {
        max_input: 512,
        max_value: 512,
        max_elements: 64,
        max_depth: 16,
    };
    let mut frames = Frames::<16>::new();
    let mut work = WorkBudget::new(100_000);
    let message = cms::read_signed_data_der(&encoded, limits, &mut frames, &mut work)?;
    let content = message.content.ok_or(Error::Invalid)?;
    if message.content_type_oid != expected {
        return Err(Error::Invalid);
    }

    let der = EnvelopeEncoding::Der;
    let mut members = Signers::new(message.signers, der, limits, &mut frames, &mut work)?;
    let member = members.next(&mut frames, &mut work)?.ok_or(Error::Invalid)?;
    if members.next(&mut frames, &mut work)?.is_some() {
        return Err(Error::Invalid);
    }
    let signer = cms::read_signer_info(member.encoded, der, limits, &mut frames, &mut work)?;
    let algorithm = message.check_digest_algorithm(
        signer.digest_algorithm, limits, &mut frames, &mut work,
    )?;
    if algorithm != DigestAlgorithm::Sha256 {
        return Err(Error::Invalid);
    }
    let mut policy = AttributePolicy::new(AttributeEncoding::Der);
    policy.other_attributes = OtherAttributes::Reject;
    let attributes = cms::read_signed_attributes(
        signer.signed_attributes.ok_or(Error::Invalid)?,
        policy, limits, &mut frames, &mut work,
    )?;

    let mut output = [0u8; 32];
    for (octets, should_match) in [(content, true), (&b"\x04\x03abd"[..], false)] {
        let digest = cms::content_digest(
            octets, algorithm, limits, &mut frames, &mut work, &mut output,
        )?;
        let verdict = attributes.check_content_digest(expected, algorithm, digest, &mut work)?;
        if verdict.passed() != should_match {
            return Err(Error::Invalid);
        }
    }
    println!("CMS: 1 signer, SHA-256 matches abc, changed content rejected");
    Ok(())
}
```

Expect `CMS: 1 signer, SHA-256 matches abc, changed content rejected`.

## Follow the bytes through the checks

Each view borrows the input slice. You can reuse the frames for the next
read while keeping the first result. Each call charges the same `WorkBudget`. The second call to `next` must return `Ok(None)`. The `?`
propagates a malformed signer or exhausted budget instead of treating
it as the end of the set.

`read_signer_info` demonstrates how to parse an isolated signer. If the
cursor already gave you a parsed `member`, you can use it directly.
The `content_digest` result borrows the output array. Compare it before
reusing that array on the second pass.

The message lists its digest algorithms in a set. The signer also names
a digest algorithm. Check that the signer's choice appears in the set,
then require SHA-256 for this example. The membership check alone would
allow a different listed algorithm.

The attached value is `04 03 61 62 63`. The first byte identifies an
OCTET STRING and the second gives its length. Pass all five bytes to the
CMS digest helper. It hashes just `61 62 63`. The second pass supplies
`04 03 61 62 64` while keeping the original attributes. That comparison
must finish successfully and return `Verdict::Fail`.

When signed attributes are present, the signature covers their encoded
set. The digest you just calculated covers the document. Keep the
original attribute bytes for the signature check. Re-encoding the
attributes could change what the verifier sees.

For a smaller build, select `cms-signed-data-der`, `cms-signers-der`,
`cms-attributes-der` and `cms-verify-content-sha256` in your
[application manifest](/rust-reference/#application-builds). If your protocol allows BER envelopes, use
`cms-signed-data-ber` with `read_signed_data_ber` and select the matching
signer reader. Signed attributes have their own encoding policy. Feed
both slices of `signature_input` to the signature verifier in order.

A detached message omits the OCTET STRING. An attached empty document
contains `04 00`. For detached input, obtain the original document from
its external source. See [signature and trust checks](/rust/validation/).
