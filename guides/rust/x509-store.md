<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace a certificate trust store in Rust

A validation starts with one set of trusted roots. Halfway through, your
application removes a root. A snapshot lets that validation finish with
the same roots it started with. New readers see the change
as soon as you publish it. If a removal must affect work in progress,
check the revision again before acting on a result and restart validation
when it changed.

These exercises use the NIST PKITS test root in `tests/vectors`. Approve
that root only for this test. In an application, authenticate and persist
each change before publication. Serialize store operations on one thread.

## Publish borrowed records with the safe crate

From the directory containing the `tiny-crypto-c` checkout, create a sibling
application.

```sh
cargo new trust-check
cd trust-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe
```

Save these selections as `crypto.toml` beside `Cargo.toml`. One enables
snapshot storage and the other reads the root certificate's anchor controls.

```toml
schema = 1
select = ["x509-store-snapshot", "x509-trust-anchor-from-certificate"]
```

Save the program in `src/main.rs`. Each `Slot` holds one version. With two
slots you can replace the current version once while a reader keeps the
first one alive. The next change must wait for that reader to finish.

```rust
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        store::{AnchorRecord, CandidateSource, CertificateDer, Slot, Store},
        trust_anchor::from_certificate_der,
        CertificateWorkspace,
    },
    Error,
};

fn main() -> Result<(), Error> {
    let root = include_bytes!(
        "../../tiny-crypto-c/tests/vectors/x509/nist/pkits/certs/TrustAnchorRootCertificate.crt"
    );
    let issuer = include_bytes!(
        "../../tiny-crypto-c/tests/vectors/x509/nist/pkits/certs/GoodCACert.crt"
    );
    let limits = Limits {
        max_input: 8192, max_value: 8192, max_elements: 128, max_depth: 16,
    };
    let mut parser = CertificateWorkspace::<16, 32>::new();
    let anchor = from_certificate_der(root, limits, &mut parser)?;
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(issuer)];
    let initial = CandidateSource { candidates: &candidates, anchors: &anchors };
    let empty = CandidateSource { candidates: &[], anchors: &[] };
    let mut slots = [Slot::new(), Slot::new()];
    let store = Store::new(&mut slots);
    assert!(store.acquire()?.is_none());

    store.publish(0, initial)?;
    let old = store.acquire()?.expect("published revision 1");
    assert_eq!(store.publish(0, empty), Err(Error::Invalid));
    store.publish(1, empty)?;
    let current = store.acquire()?.expect("published revision 2");
    assert!(current.records().anchors.is_empty());
    assert_eq!(old.records().anchors.len(), 1);

    assert_eq!(store.publish(2, initial), Err(Error::Limit));
    drop(old);
    store.publish(2, initial)?;
    assert_eq!(store.revision(), 3);
    Ok(())
}
```

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

Revision zero means the store has never published records. Revision two
is a real snapshot with zero trusted anchors. The example deliberately
uses the old revision once to show the stale update error. In an application,
review the new state before approving another update.

Keep the record arrays and DER alive for the store's lifetime. With
`x509-path-discover` enabled, pass `reader.records()` to
`x509::path::discover`. Keep the reader until you finish using the path.
A candidate can help build a chain. Only a separately approved anchor
establishes trust.

## Validate from a snapshot with the installed host library

The [host binding](/rustdoc/tiny_crypto_host/) copies the DER during
`prepare`. Count every occurrence when choosing `bytes_per_slot`. The root
appears twice here because it serves as both an anchor and a signer of a
certificate revocation list (CRL). The two CRLs cover the issuing CA and
the leaf. The fixed evaluation time belongs to this historical test.

Save the following as `host-check.rs` in your application directory.

```rust
use tiny_crypto_host::{
    ffi,
    validation::UtcTime,
    x509_store::{Error, Records, Store},
};

fn main() -> Result<(), Error> {
    assert!(ffi::layouts_match());
    let read = |name: &str| {
        std::fs::read(format!("tests/vectors/x509/nist/pkits/{name}"))
            .expect("run from the tiny-crypto-c root")
    };
    let root = read("certs/TrustAnchorRootCertificate.crt");
    let issuer = read("certs/GoodCACert.crt");
    let leaf = read("certs/ValidCertificatePathTest1EE.crt");
    let root_crl = read("crls/TrustAnchorRootCRL.crl");
    let issuer_crl = read("crls/GoodCACRL.crl");
    let size = 2 * root.len() + issuer.len() + root_crl.len() + issuer_crl.len();
    let store = Store::new(2, size)?;
    store.prepare(Records {
        anchors: &[&root],
        candidates: &[&issuer, &root],
        crls: &[&root_crl, &issuer_crl],
    })?.publish(0)?;
    let old = store.acquire()?.expect("published revision 1");

    let mut update = store.prepare(Records::default())?;
    assert_eq!(update.publish(0), Err(Error(ffi::TC_FFI_STALE)));
    update.publish(1)?;
    let current = store.acquire()?.expect("published revision 2");
    assert_eq!(current.revision(), 2);
    assert!(current.records().anchors.is_empty());

    let at = UtcTime {
        year: 2026, month: 9, day: 29, hour: 18, minute: 0, second: 0,
    };
    let report = old.trust(at).validate_certificate(&leaf)?;
    assert_eq!(report.anchor_index, Some(0));
    assert!(report.revocation_checked);
    assert_eq!(
        current.trust(at).validate_certificate(&leaf),
        Err(Error(ffi::TC_FFI_ARGUMENT))
    );
    Ok(())
}
```

Set `PREFIX` to the full host installation directory. From the library
checkout, compile both pieces against the same revision on Linux or macOS.

```sh
demo=../trust-check
rustc --edition=2021 --crate-type=rlib --crate-name tiny_crypto_host \
  bindings/rust/host.rs -L "native=$PREFIX/lib" -l dylib=tiny-crypto-c-ffi \
  -o "$demo/libtiny_crypto_host.rlib"
rustc --edition=2021 "$demo/host-check.rs" -L "native=$PREFIX/lib" \
  --extern "tiny_crypto_host=$demo/libtiny_crypto_host.rlib" -o "$demo/host-check"
LD_LIBRARY_PATH="$PREFIX/lib" DYLD_LIBRARY_PATH="$PREFIX/lib" "$demo/host-check"
```

A stale update stays prepared. Drop it to free the slot if you abandon the
change. A successful publication ends that preparation. Dropping the last
reader of a retired revision makes its slot available again.

`reader.trust(at)` starts with strict checks and requires revocation evidence.
Configure purpose and key usage on the returned `Trust` for each validation.
Publishing an empty set removes trust for new readers. Trying to validate
with zero anchors returns `TC_FFI_ARGUMENT`.
