<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in Rust

The four bytes `Test` have two valid signatures under the same 2048-bit
RSA key. One uses PKCS #1 v1.5 and the other uses PSS. Both signatures
occupy 256 bytes. Use the scheme and parameters your protocol specifies. If that
check fails, reject the message.

## Verify both signatures and catch a one-bit change

From the directory containing the `tiny-crypto-c` checkout, create a
sibling project. The `full` feature includes both verifiers and the
low-level operations used to inspect the signatures.

`apply_raw` needs the [`footgun-rsa-raw` feature](/footguns-rust/#raw-rsa),
which is off by default because RSA without a padding scheme gives no
security. Applications decide with the `verify` methods and leave it off.

```sh
cargo new rsa-check
cd rsa-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full,footgun-rsa-raw
```

Save the program below in `src/main.rs` and run `cargo run`. The program
uses case 3 of the Wycheproof files
`rsa_signature_2048_sha256_test.json` and
`rsa_pss_2048_sha256_mgf1_32_test.json`. Keep every byte of each
signature, including any leading zeros.

The example checks the modulus width and compares two public exponents.
In big-endian order `[1, 0, 1]` is 65537, which passes the exponent range
check. The even value 65536 fails. These checks leave the choice of a
[trusted public key](/rust/x509/) to your application.

The program [hashes](/rust/hash/) the message once. The two hash types in
`Pss<256, PssHash, PssHash>` select SHA-256 for the message and the MGF1
mask generator. The number 256 is the modulus size in bytes. Verification
takes the expected salt length, 32 bytes, and reads the salt from the
encoded message.

```rust
use tiny_crypto_rust::{
    hash::Sha256,
    rsa::{
        self,
        pss::{Pss, Sha256 as PssHash},
        rsa2048::{pkcs1v15::Sha256 as V15, PreparedPublicKey, PublicKey},
        WorkBudget, WorkspaceWord,
    },
    Error,
};

type Pss256 = Pss<256, PssHash, PssHash>;

fn main() -> Result<(), Error> {
    let exponent = [1, 0, 1];
    assert!(rsa::modulus_supported(2048));
    assert!(rsa::exponent_in_fips_range(&exponent).passed());
    assert!(!rsa::exponent_in_fips_range(&[1, 0, 0]).passed());
    let key = PublicKey::from_components(MODULUS, &exponent)?;
    let digest = Sha256::digest(b"Test")?;

    let words = V15::verify_workspace_words()
        .max(Pss256::verify_workspace_words())
        .max(PublicKey::raw_workspace_words())
        .max(PreparedPublicKey::prepare_workspace_words())
        .max(Pss256::verify_prepared_workspace_words());
    let mut scratch = vec![0; words];
    let verify_v15 = |hash: &[u8; 32], scratch: &mut [WorkspaceWord]| {
        let mut work = WorkBudget::new(V15::verify_work(&key));
        V15::verify(&key, hash, V15_SIGNATURE, scratch, &mut work)
    };
    let verify_pss = |hash: &[u8; 32], scratch: &mut [WorkspaceWord]| {
        let mut work = WorkBudget::new(Pss256::verify_work(&key, SALT.len())?);
        Pss256::verify(&key, hash, PSS_SIGNATURE, SALT.len(), scratch, &mut work)
    };

    verify_v15(&digest, &mut scratch)?;
    verify_pss(&digest, &mut scratch)?;
    let mut changed = digest;
    changed[0] ^= 1;
    assert_eq!(verify_v15(&changed, &mut scratch), Err(Error::Invalid));
    assert_eq!(verify_pss(&changed, &mut scratch), Err(Error::Invalid));

    // Compare the encoding produced on each side of the signature operation.
    let mut encoded = [0; 256];
    let mut recovered = [0; 256];
    let mut encode_v15 = WorkBudget::new(V15::encode_work());
    V15::encode(&digest, &mut encoded, &mut encode_v15)?;
    let mut recover_v15 = WorkBudget::new(key.raw_work());
    key.apply_raw(
        V15_SIGNATURE,
        &mut recovered,
        &mut scratch,
        &mut recover_v15,
    )?;
    assert_eq!(recovered, encoded);

    let mut encode_pss = WorkBudget::new(Pss256::encode_work(SALT.len())?);
    Pss256::encode(&digest, SALT, &mut encoded, &mut encode_pss)?;
    let mut recover_pss = WorkBudget::new(key.raw_work());
    key.apply_raw(
        PSS_SIGNATURE,
        &mut recovered,
        &mut scratch,
        &mut recover_pss,
    )?;
    assert_eq!(recovered, encoded);
    println!("RSA-2048: both encodings match");

    // Prepare the key once. Keep the cache separate from temporary scratch.
    let mut cache = vec![0; PreparedPublicKey::cache_words()];
    let mut setup = WorkBudget::new(PreparedPublicKey::prepare_work());
    let prepared = PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut setup)?;
    let units = prepared.public_work();
    assert_eq!(units, 52);

    let cached_v15 = |hash: &[u8; 32], scratch: &mut [WorkspaceWord]| {
        let mut work = WorkBudget::new(V15::verify_prepared_work(&prepared));
        V15::verify_prepared(&prepared, hash, V15_SIGNATURE, scratch, &mut work)
    };
    let cached_pss = |hash: &[u8; 32], scratch: &mut [WorkspaceWord]| {
        let mut work = WorkBudget::new(Pss256::verify_prepared_work(&prepared, SALT.len())?);
        Pss256::verify_prepared(
            &prepared,
            hash,
            PSS_SIGNATURE,
            SALT.len(),
            scratch,
            &mut work,
        )
    };
    cached_v15(&digest, &mut scratch)?;
    cached_pss(&digest, &mut scratch)?;
    assert_eq!(cached_v15(&changed, &mut scratch), Err(Error::Invalid));
    assert_eq!(cached_pss(&changed, &mut scratch), Err(Error::Invalid));
    cached_v15(&digest, &mut scratch)?;
    cached_pss(&digest, &mut scratch)?;
    drop(prepared);
    println!("Prepared key: {units} public work units");
    Ok(())
}

const MODULUS: &[u8; 256] = b"\
    \xa2\xb4\x51\xa0\x7d\x0a\xa5\xf9\x6e\x45\x56\x71\x51\x35\x50\x51\
    \x4a\x8a\x5b\x46\x2e\xbe\xf7\x17\x09\x4f\xa1\xfe\xe8\x22\x24\xe6\
    \x37\xf9\x74\x6d\x3f\x7c\xaf\xd3\x18\x78\xd8\x03\x25\xb6\xef\x5a\
    \x17\x00\xf6\x59\x03\xb4\x69\x42\x9e\x89\xd6\xea\xc8\x84\x50\x97\
    \xb5\xab\x39\x31\x89\xdb\x92\x51\x2e\xd8\xa7\x71\x1a\x12\x53\xfa\
    \xcd\x20\xf7\x9c\x15\xe8\x24\x7f\x3d\x3e\x42\xe4\x6e\x48\xc9\x8e\
    \x25\x4a\x2f\xe9\x76\x53\x13\xa0\x3e\xff\x8f\x17\xe1\xa0\x29\x39\
    \x7a\x1f\xa2\x6a\x8d\xce\x26\xf4\x90\xed\x81\x29\x96\x15\xd9\x81\
    \x4c\x22\xda\x61\x04\x28\xe0\x9c\x7d\x96\x58\x59\x42\x66\xf5\xc0\
    \x21\xd0\xfc\xec\xa0\x8d\x94\x5a\x12\xbe\x82\xde\x4d\x1e\xce\x6b\
    \x4c\x03\x14\x5b\x5d\x34\x95\xd4\xed\x54\x11\xeb\x87\x8d\xaf\x05\
    \xfd\x7a\xfc\x3e\x09\xad\xa0\xf1\x12\x64\x22\xf5\x90\x97\x5a\x19\
    \x69\x81\x6f\x48\x69\x8b\xcb\xba\x1b\x4d\x9c\xae\x79\xd4\x60\xd8\
    \xf9\xf8\x5e\x79\x75\x00\x5d\x9b\xc2\x2c\x4e\x5a\xc0\xf7\xc1\xa4\
    \x5d\x12\x56\x9a\x62\x80\x7d\x3b\x9a\x02\xe5\xa5\x30\xe7\x73\x06\
    \x6f\x45\x3d\x1f\x5b\x4c\x2e\x9c\xf7\x82\x02\x83\xf7\x42\xb9\xd5";
const V15_SIGNATURE: &[u8; 256] = b"\
    \x26\x44\x91\xe8\x44\xc1\x19\xf1\x4e\x42\x5c\x03\x28\x21\x39\xa5\
    \x58\xdc\xda\xeb\x82\xa4\x62\x81\x73\xcd\x40\x7f\xd3\x19\xf9\x07\
    \x6e\xae\xbc\x0d\xd8\x7a\x1c\x22\xe4\xd1\x78\x39\x09\x68\x86\xd5\
    \x8a\x9d\x5b\x7f\x7a\xeb\x63\xef\xec\x56\xc4\x5a\xc7\xbe\xad\x42\
    \x03\xb6\x88\x6e\x1f\xaa\x90\xe0\x28\xec\x0a\xe0\x94\xd4\x6b\xf3\
    \xf9\x7e\xfd\xd1\x90\x45\xcf\xbc\x25\xa1\xab\xda\x24\x32\x63\x9f\
    \x98\x76\x40\x5c\x0d\x68\xf8\xed\xbf\x04\x7c\x12\xa4\x54\xf7\x68\
    \x1d\x5d\x5a\x2b\x54\xbd\x37\x23\xd1\x93\xdb\xad\x43\x38\xba\xad\
    \x75\x32\x64\x00\x6e\x2d\x08\x93\x1c\x4b\x8b\xb7\x9a\xa1\xc9\xca\
    \xd1\x0e\xb6\x60\x5f\x87\xc5\x83\x1f\x6e\x2b\x08\xe0\x02\xf9\xc6\
    \xf2\x11\x41\xf5\x84\x1d\x92\x72\x7d\xd3\xe1\xd9\x9c\x36\xbc\x56\
    \x0d\xa3\xc9\x06\x7d\xf9\x9f\xca\xf8\x18\x94\x1f\x72\x58\x8b\xe3\
    \x30\x32\xba\xd2\x2c\xaf\x67\x04\x22\x3b\xb1\x14\xd5\x75\xb6\xd0\
    \x2d\x9d\x22\x2b\x58\x00\x05\xd9\x30\xe8\xf4\x0c\xce\x9f\x67\x2e\
    \xeb\xb6\x34\xa2\x01\x77\xd8\x43\x51\x62\x79\x64\xb8\x3f\x20\x53\
    \xd7\x36\xa8\x4a\xb1\xa0\x05\xf6\x3b\xd5\xba\x94\x3d\xe6\x20\x5c";
const PSS_SIGNATURE: &[u8; 256] = b"\
    \x40\x1e\xb0\x3c\xdb\x47\xca\x88\x03\x3e\x30\x30\xf6\xbd\xec\xba\
    \xc8\xf5\xc8\xfc\x1d\xd6\xa1\x3d\x23\xd3\x79\xed\x9a\x2b\x30\x98\
    \x91\xd1\x3d\x74\xfe\xa9\xd2\x1d\x15\x9b\x9e\x6d\x8f\x37\xef\xa2\
    \x48\x99\x62\xe2\x45\x55\xf5\x6d\xd4\x34\xff\x1d\x31\xce\x4f\x9f\
    \x5a\xbd\x3f\x22\xcb\xea\x8b\x69\x1d\x6a\x11\xe4\x4e\xfb\x83\xe2\
    \xbc\xa1\x55\xe6\xa1\x64\x32\x5e\x0f\xde\x2a\x88\x65\xaf\xd5\xc9\
    \xf5\x11\x61\xa9\xd6\x15\xf6\x2a\xf7\xec\x2e\x31\xb3\xe5\xab\x64\
    \x9c\x16\x44\x90\xd3\x1d\x88\xcf\xae\x35\xb8\x4a\xea\x79\x25\x69\
    \x0f\x92\x9a\x14\x4b\x6d\x2f\x48\xe8\xfb\x89\x4a\x52\xde\xec\xd1\
    \xb9\xa6\x49\x69\x90\xc4\xec\xf1\x58\x86\x99\xa4\x2c\xac\xd1\x0c\
    \x53\xaf\x35\x05\x14\xe4\x29\x1e\xa9\xa0\x58\xe7\x7f\x10\x1e\x32\
    \xc1\xc0\xce\xfa\x61\xd9\x45\xf7\xbc\x93\x1f\x8b\xd1\x9e\x7b\xa3\
    \x16\x93\x58\xa6\x0e\x5a\x8b\x01\x23\xbc\x31\x99\xb9\xfd\xca\xfe\
    \x8e\x51\x9c\x41\xba\x67\x54\x91\xa2\x7b\x85\xe4\x4e\xf2\xd7\x72\
    \x77\xc1\x0f\xe1\x07\x29\x3c\x82\x90\x18\x69\x13\xbc\x9a\x99\xb6\
    \x40\xd8\xda\x04\x1b\x64\xf3\x1e\xab\x1d\x35\x92\x09\x85\xf4\xa5";
const SALT: &[u8; 32] = b"\
    \x9b\x0e\xd6\x4f\x30\x8e\xd9\x7f\xc9\xf1\x45\x6a\x17\xaa\xcb\x2e\
    \xed\xba\x98\xa6\xff\x72\x1b\x4e\x8d\x50\x4b\x0d\x0a\xd4\x9a\x52";
```

Expect two lines.

```text
RSA-2048: both encodings match
Prepared key: 52 public work units
```

Each verifier accepts the original digest and returns `Error::Invalid` after
one bit changes. Each call gets a fresh work budget. The operations run
in sequence, so one scratch buffer sized for the largest request suffices.
A short buffer or exhausted budget yields `Error::Limit`. Only `Ok(())` confirms a valid signature.

## Inspect an encoding

The middle of the program checks how the test signatures were built.
`apply_raw` raises each signature to the public exponent modulo the
modulus. The result is a 256-byte block. The example compares that block
with the one the encoder builds from the digest. For PSS this comparison
requires the exact salt the test signer used. A signer creating a new PSS
signature needs fresh random salt.

Use the scheme's `verify` method for a signature decision. A successful
`apply_raw` call tells you the arithmetic completed.

## Reuse a public key

If the same issuer signs many messages, prepare its public key once.
The final part of the example verifies both signatures with one prepared
key. It rejects the changed digest, then accepts both original signatures
again without rebuilding the cache.

`PreparedPublicKey::prepare` borrows the key bytes and a separate cache.
Keep them alive while the prepared key is in use. The scratch buffer is
available again as soon as each call returns. `drop(prepared)` clears the
setup and releases the borrows. The caller still owns the cache, which
contains public data.

With exponent 65537, `public_work()` reports 52 units for the public
arithmetic alone. Each verifier also checks the signature encoding.
Use its `verify_prepared_work` result for the complete budget. The PSS
query also takes the expected salt length.

For a smaller build that verifies only precomputed SHA-256 digests with
PKCS #1 v1.5, select `rsa2048-pkcs1v15-verify-sha256` for single checks or
`rsa2048-pkcs1v15-verify-prepared-sha256` for repeated checks.

Run the prepared-key rejection example from the repository root.

```sh
cargo run --locked -p tiny-crypto-rust --features rsa2048-pkcs1v15-verify-prepared-sha256 --example rsa-v15-prepared-link
```
