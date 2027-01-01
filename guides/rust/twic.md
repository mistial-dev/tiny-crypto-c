<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# TWIC credentials in Rust

Choose the application and card profile first. A Transportation Worker Identification Credential (TWIC) can expose different objects through its TWIC and Personal Identity Verification (PIV) applications. Keep the profile, original response bytes, trust sources and evaluation time together throughout an authentication decision.

## Try the identifier and privacy operations

The following program uses the identifier from TWIC Part 2 v5 appendix D and synthetic key material. From the directory containing your `tiny-crypto-c` checkout, create a sibling application. The `full` feature makes the examples easy to run. For a smaller build, choose the selectors in each section in your [application manifest](/rust-reference/#application-builds).

```sh
cargo new twic-check
cd twic-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program as `src/main.rs` and run `cargo run`. It compares the NEXGEN UUID with three FASC-N fields, rejects a changed namespace and checks an encrypted synthetic object against a known result.

```rust
use tiny_crypto_rust::{
    credentials::{
        fascn::Fascn,
        twic::{NexgenUuid, PrivacyKey},
    },
    Error,
};

fn main() -> Result<(), Error> {
    let uuid = [
        0x91, 0xbe, 0x20, 0x94, 0xf6, 0xdc, 0x53, 0x49,
        0x80, 0x00, 0x40, 0x90, 0xe4, 0x9e, 0x50, 0x5c,
    ];
    let number = NexgenUuid::decode(&uuid)?.number();
    assert_eq!(number, 70_991_055_048_796);
    assert_eq!(NexgenUuid::encode(number)?, uuid);
    let mut fields = Fascn {
        agency: 7099, system: 1055, credential: 48_796,
        person: 0, organization: 0, series: 0, issue: 0,
        category: 0, association: 0,
    };
    assert!(NexgenUuid::matches_fascn(&uuid, &fields)?.passed());
    fields.credential += 1;
    assert!(!NexgenUuid::matches_fascn(&uuid, &fields)?.passed());
    let mut changed = uuid;
    changed[7] ^= 1;
    assert_eq!(NexgenUuid::decode(&changed), Err(Error::Invalid));

    let key = PrivacyKey::new(&core::array::from_fn(|i| i as u8));
    let message = b"TWIC synthetic";
    let mut buffer = [0u8; 16];
    assert_eq!(PrivacyKey::encrypted_len(message.len())?, buffer.len());
    buffer[..message.len()].copy_from_slice(message);
    let ciphertext = key.encrypt_in_place(&mut buffer, message.len())?;
    assert_eq!(ciphertext, &[
        0x78, 0xd7, 0x4a, 0x51, 0x63, 0x67, 0x6a, 0x2a,
        0xf4, 0x70, 0x49, 0xe0, 0xcd, 0xa2, 0x1d, 0xb5,
    ]);
    assert_eq!(key.decrypt_in_place(&mut buffer)?, message);
    Ok(())
}
```

## Match a NEXGEN identifier

Select `twic-uuid-read`, `twic-uuid-write` and `twic-uuid-match` for the three operations above. `NexgenUuid::decode` checks the namespace. `encode` accepts a 14-digit decimal number, including leading zeros supplied by the field widths. In `7099-1055-048796` the fields have widths four, four and six.

Use [FASC-N decoding](/rust/fascn/) for the 25-byte card identifier. `matches_fascn` compares only agency, system and credential. It returns `Verdict::Fail` for differing identifiers. Distinguish that answer from an error for malformed data. Authenticate both sources before relying on a match.

## Read an application and retain the inventory

| Task | Selectors | Rust operation |
| --- | --- | --- |
| Read an existing SELECT response | `twic-application` | `read_twic_application` checks the application properties. Choose Legacy compatibility explicitly when required. |
| Select and fetch objects | `twic-select`, `twic-get-data`, `twic-status` | `Link::select_twic` and `get_twic_data` borrow response storage. `classify_twic_status` interprets a status in command context. |
| Find object tags | `twic-catalog-legacy`, `twic-catalog-nexgen` | Choose the catalog for the selected profile. |
| Read an inventory | `twic-inventory-legacy`, `twic-inventory-nexgen` | Use `Link::read_inventory` after selection. Keep the original bytes for signed digest checks. |
| Interpret card data | `twic-object-discovery`, `twic-object-printed`, `twic-object-face` | Parse discovery, printed fields and face records with the selected TWIC profile. Authenticate signed records before using them. |
| Read a CHUID | `twic-object-chuid-signed`, `twic-object-chuid-unsigned` | `Chuid::read` retains the signed spans in wire order. The unsigned selector also needs [`footgun-unsigned-chuid`](/footguns-rust/#unsigned-twic-chuid), off by default because nothing authenticates that object on its own. Bind it through authenticated inventory evidence. |
| Read or decompress a certificate | `twic-object-certificate-read`, `twic-object-certificate-decode` | Keep the original DER or the decoded buffer alive through validation. |

For PIV objects on a TWIC card, use the PIV readers. When preparing CRLs, add `piv-card-crl-targets` and call `Inventory::crl_targets` with one slot per distinct issuer and serial, decode scratch and a budget. These candidates help prepare lookups. Check that each required certificate has authenticated revocation evidence.

## Authenticate Legacy and NEXGEN cards

Use separate trust contexts for card keys and content signers at the same evaluation time. Select `twic-certificate-profile` for TWIC certificate usage and `piv-cms-twic-oids` with `AttributeOids::PivTwic` for the paired CMS identifiers. Preserve the original signed bytes. Where a secure messaging certificate is required, add `twic-cvc-signer-authenticate` to the [CVC signer workflow](/rust/piv-cvc/).

### Legacy

With `twic-legacy-authenticate-live`, `Link::authenticate_twic_legacy` starts on TWIC and finishes on PIV. It reads the signed and unsigned TWIC CHUIDs, fingerprint and Security Object, then checks the PIV CHUID and plain DER 9E certificate. The signed identifiers must agree. A fresh PIV 9E proof completes the exchange.

The default receipt covers the stored encrypted fingerprint. To verify the fingerprint signature as well, use `authenticate_twic_legacy_with_fingerprint` with the Privacy Key and a plaintext buffer sized for the full ciphertext. See [Legacy build requirements](/rust-reference/#twic-legacy-authentication).

### NEXGEN

With `twic-nexgen-authenticate`, `Link::authenticate_retained_twic_nexgen` binds retained certificate DER and the signed CHUID to a fresh 9E proof. For on-link reads including the Security Object, select `twic-nexgen-authenticate-live` and call `Link::authenticate_twic_nexgen`. Require each biometric your policy depends on. The receipt describes the evidence actually checked.

- `twic-nexgen-authenticate-live-gzip` allows a TWIC application to supply a compressed 9E certificate. Set `LiveReads::certificate_gzip` with a dedicated DER destination, workspace and budget. The TWIC card's PIV application uses plain DER.
- `twic-nexgen-authenticate-live-embedded-biometric-signer` and `piv-biometric-embedded-signer` support a separately trusted embedded signer. Supply the object's `BiometricBuffers::embedded_signer_trust` under the same time policy.
- Select the proof algorithm that matches the accepted key. `twic-nexgen-key-proof-ecdsa-p384`, `twic-nexgen-key-proof-rsa2048-pkcs1v15` and `twic-nexgen-key-proof-rsa2048-pss` expose the corresponding `Link::prove_twic_nexgen_key` choices. Use the PIV alternate route only after checking TWIC issuance and identifiers.

See [NEXGEN build requirements](/rust-reference/#twic-nexgen-authentication) for the CMS, digest and evidence dependencies. Both live workflows check the held cancellation snapshot before and after proof. Online Certificate Status Protocol (OCSP) responses and certificate revocation lists (CRLs) cover certificate status. Check the canceled card list separately for cancellation of the credential.

## Protect private objects

| Input | Selector | Constructor |
| --- | --- | --- |
| Complete DFC101 card container | `twic-tpk-card` | `PrivacyKey::from_card` |
| C0, C1 and C2 fields inside the container | `twic-tpk-contents` | `PrivacyKey::from_contents` |
| ZTA barcode field | `twic-tpk-barcode` | `PrivacyKey::from_barcode` |

`twic-object-encrypt` provides `encrypted_len` and `encrypt_in_place`. Reserve room for the full PKCS#7 padding block when plaintext is already aligned. `twic-object-decrypt` takes a complete nonempty sequence of 16-byte blocks. Invalid padding clears the buffer. A valid result borrows the plaintext prefix.

Check the signed digest over the original stored bytes before decryption. Verify the recovered biometric signature and its binding to the authenticated credential before use. Dropping `PrivacyKey` clears the owned key. Clear the source buffers and any recovered private data after use, including on error.

## Choose a cancellation-list representation

Select `twic-ccl-row` for a single record, `twic-ccl-stream` for incremental ingestion or `twic-ccl-csv-lookup` for a complete publication. For repeated queries, `twic-ccl-index-memory` reads a sorted packed image and `twic-ccl-index-source` borrows a `KeySource`. Combine `twic-ccl-freshness` and `twic-ccl-snapshot` to enforce the publication floor and maximum age across updates.

## Check the Rust binding

From the repository root, run the identifier, barcode and private-object tests with the full feature set.

```sh
cargo test --locked -p tiny-crypto-rust --features full --test credentials
```
