<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Rust operations by task

Use [Tiny-Crypto-Rust](/rust/) when Cargo can compile the native sources into your application. Its `no_std` API uses borrowed slices, fixed-width arrays and caller-owned workspaces. Use the [Rust host binary interface (ABI)](/ffi/#rust-host-abi) when your process loads the installed shared library.

## Choose a build

| Interface | How to build | What the caller owns |
| --- | --- | --- |
| `tiny-crypto-rust` | Add the safe crate and select Cargo features or an [application manifest](/rust-reference/#application-builds). | Input and output storage, limits and any required scratch. Handle `Result` at each call. |
| `tiny-crypto-c-sys` | Cargo generates raw declarations for the selected native archive. | The C contracts for pointers, initialization, lifetimes, status values and wiping. |
| `bindings/rust/ffi.rs` | Link `tiny-crypto-c-ffi` and check its ABI version and capabilities before use. | The installed library, compatible layouts, workspace alignment and callback lifetimes. |

Use the [Rust API reference](/rustdoc/tiny_crypto_rust/) for feature requirements, borrowed lifetimes, error types and examples. It shows the crate with all features enabled.

The [standalone Rust reference](/rustdoc/tiny_crypto_host/) groups the host clients by module. Its `ffi` module gives the raw declarations for the installed shared library.

The safe crate starts with an empty default feature set. `tiny_crypto_rust::BUILD_REPORT` records the resolved operations and native settings. Check the [resource and implementation choices](/rust-reference/#tune-native-implementations) before measuring an embedded image.

## Protect a message

| Task | Safe module | Inputs and result |
| --- | --- | --- |
| Encrypt and authenticate a packet | `aead` | [GCM, CCM, EAX, EAX-prime or SIV](/rust-reference/#authenticated-encryption). Pass the required nonce or ordered associated data and retain the detached tag. Release plaintext only after a successful open. |
| Authenticate cleartext | `mac` | [HMAC, KMAC256, AES-CMAC, DES/TDEA-CMAC or ISO 9797](/rust-reference/#message-authentication). Supply the protocol's key, bytes and tag length. Compare a received tag through the verifier. |
| Hash bytes | `hash`, `blake2` | [SHA-256](/rust/examples/), [legacy MD5](/rust/md5/) or [BLAKE2](/rust-reference/#stream-ciphers-and-blake2). Finalizing a streaming digest consumes the state. |
| Detect transmission errors | `checksum` | [CRC_A, CRC_B, IEEE or DESFire CRC-32](/rust/crc/). Update in wire order and apply the protocol's byte order to the result. |

### Seal a packet and reject altered associated data

Create a sibling application from the directory containing `tiny-crypto-c`. These commands select just the operations used in the examples on this page.

```sh
cargo new message-check
cd message-check
cargo add --path ../tiny-crypto-c/bindings/rust/safe \
  --features aes128-gcm-seal,aes128-gcm-open,hmac-sha256-generate,hmac-sha256-verify,blake2,pbkdf2-sha256
```

Save each Rust program separately as `src/main.rs` and run `cargo run`. The examples use public test inputs. In a live system, keep the key secret and use a unique GCM nonce for every message encrypted under that key.

```rust
use tiny_crypto_rust::{
    aead::gcm::{Aes128, Nonce, TagLength},
    Error,
};

fn main() -> Result<(), Error> {
    let key = Aes128::new([0x41; 16]);
    let nonce = Nonce::new(&[0x22; 12])?;
    let mut packet = *b"payload";
    let tag = key.seal_in_place(nonce, b"header", &mut packet, TagLength::FULL)?;
    let mut altered = packet;
    key.open_in_place(nonce, b"header", &mut packet, &tag)?;
    assert_eq!(&packet, b"payload");
    assert_eq!(
        key.open_in_place(nonce, b"changed", &mut altered, &tag),
        Err(Error::Invalid)
    );
    assert_eq!(altered, [0; 7]);
    Ok(())
}
```

Sealing replaces the plaintext with ciphertext. The authenticated header travels separately. Preserve the exact nonce, header, ciphertext and tag for the recipient. The failed open clears the payload buffer.

### Check an HMAC and hash a stream

`Sha256::authenticate` here belongs to `mac::hmac`. It returns a keyed tag. A BLAKE2s digest with an explicit output length illustrates a separate, unkeyed file checksum.

```rust
use tiny_crypto_rust::{blake2::Blake2s, mac::hmac::Sha256, Error};

fn main() -> Result<(), Error> {
    let key = [0x55; 32];
    let tag = Sha256::authenticate(&key, b"record")?;
    Sha256::verify(&key, b"record", &tag)?;
    assert_eq!(Sha256::verify(&key, b"changed", &tag), Err(Error::Invalid));

    let mut hasher = Blake2s::new(32)?;
    hasher.update(b"rec")?;
    hasher.update(b"ord")?;
    let mut digest = [0; 32];
    hasher.finalize_into(&mut digest)?;
    Ok(())
}
```

For a protocol that compares two already computed secret byte strings, use `constant_time_eq`. For an incoming MAC, call the algorithm's verifier with the message and tag.

## Implement a specified cipher format

| Task | Safe module | Input and state |
| --- | --- | --- |
| Transform a single AES block | `block` | [Fixed-width AES](/rust-reference/#blocks-and-cipher-modes) takes a typed key and 16-byte block. The protocol supplies the surrounding mode. |
| Process AES-CBC, CTR or OFB | `modes` | Supply the protocol's IV or counter and writable data. Respect block alignment and preserve the updated stream state across chunks. |
| Accept different AES key sizes at runtime | `aes_dynamic` | [Runtime AES](/rust-reference/#aes-with-a-runtime-key-width) checks the supplied key width against the selected operations. Propagate unsupported widths. |
| Interoperate with DES or TDEA | `des` | Choose the required block operation, direction or mode for the [existing format](/rust-reference/#blocks-and-cipher-modes). |
| Apply ChaCha20 or Salsa20 | `stream` | [Stream ciphers](/rust-reference/#stream-ciphers-and-blake2) require a key, unique nonce and starting counter. Authenticate the message separately. |

## Generate, derive and store keys

| Task | Safe module | Inputs and result |
| --- | --- | --- |
| Generate random bytes | `drbg` | [Instantiate a generator](/rust/drbg/) with a platform `Entropy` source. Propagate a failed reseed before using output. |
| Derive key bytes | `kdf` | [HKDF](/rust/hkdf/) uses secret, salt and context. [AN10922](/rust/an10922/) takes a card-specific input. [SSKDF, KBKDF and PBKDF2](/rust-reference/#key-derivation) take protocol-specific parameters and an output slice. |
| Store and recover key material | `keywrap` | [AES-KW and KWP](/rust/aes-kw/) take a separate key-encryption key. Use only the verified returned slice. |
| Verify an EC signature or compute a point | `ec` | [Fixed-width ECDSA, ECDH and point operations](/rust/ec/) take curve-specific arrays, scratch and a work budget. |
| Use RSA | `rsa` | [PKCS #1 v1.5](/rust/rsa/), [PSS](/rust-reference/#rsa-pss), [OAEP](/rust-reference/#rsa-oaep) and key operations select modulus size, digest and direction separately. |

### Bound PBKDF2 work

The HMAC-call limit bounds the work requested by parameters from a record. For SHA-256 each block yields up to 32 bytes. The 33-byte test output requires two blocks. These small iteration counts demonstrate the boundary only.

```rust
use core::num::NonZeroU32;
use tiny_crypto_rust::{kdf::pbkdf2::Sha256, Error};

fn main() -> Result<(), Error> {
    let iterations = NonZeroU32::new(10).unwrap();
    let salt = [0x51; 16];
    let mut output = [0xa5; 33];
    assert_eq!(
        Sha256::derive_into(b"example", &salt, iterations, 19, &mut output),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 33]);
    Sha256::derive_into(b"example", &salt, iterations, 20, &mut output)?;
    Ok(())
}
```

Choose a fresh salt and an iteration policy for the deployed system. The caller owns the password and derived bytes and clears them after use.

## Read encoded data and verify signatures

| Task | Safe module | Result and follow-up |
| --- | --- | --- |
| Traverse or encode a record | `tlv` | [TLV framing](/rust/tlv/) returns borrowed elements or a written prefix. Check complete consumption when one object is required. |
| Interpret ASN.1 fields | `der` | [DER readers](/rust/der/) borrow identifiers, parameters and key parts. Enforce the expected schema. |
| Decompress a certificate | `gzip` | [GZIP](/rust/gzip/) uses the destination as history. Honor the work and output limits. |
| Read a SignedData message | `cms` | [CMS](/rust/cms/) preserves signed bytes. Check the content type, signer, path and revocation policy. |
| Verify a certificate chain | `x509` | Check the [issuer signature](/rust/x509-crypto/), [path](/rust/x509-path/), [anchors](/rust/x509-trust-anchors/) and [store](/rust/x509-store/). Evaluate [CRLs](/rust/x509-crl/) or [OCSP](/rust/x509-ocsp/) for [revocation](/rust/x509-revocation/). |
| Compose trust checks | `validation` | A [validation context](/rust/validation/) borrows trust sources and policy. Inspect coverage when evidence is optional. |
| Match data group hashes | `lds` | [LDS](/rust/lds/) retains the declared digest and group numbers. Authenticate their enclosing message. |
| Read EAC card-verifiable certificates | `eac_cvc` | [EAC readers](/rust-reference/#eac-card-verifiable-certificates) expose borrowed fields, key parameters and extensions. Apply issuer policy separately. |

## Exchange card or reader messages

| Task | Safe module | Result and follow-up |
| --- | --- | --- |
| Encode a command or split a response | `apdu` | [APDU framing](/rust/apdu/) separates response data and status. Check both the transport result and card status. |
| Read PIV or TWIC cards | `piv` | [Card commands](/rust/piv-card/), [credential validation](/rust/credential-validation/), [card checks](/rust/piv-card-check/), [CVCs](/rust/piv-cvc/) and [secure messaging](/rust/piv-sm/) share application-selected profiles. |
| Interpret card identifiers | `credentials` | [FASC-N](/rust/fascn/) and [TWIC](/rust/twic/) cover identifiers, barcode fields and private objects. |
| Check a canceled card list | `twic_ccl` | [TWIC list checks](/rust/twic/) separate membership, authenticated publication and freshness. |
| Open a GlobalPlatform channel | `scp_tdea`, `scp03`, `scp11` | Select [SCP01/02](/rust-reference/#scp01-and-scp02), [SCP03](/rust/scp/) or [SCP11](/rust-reference/#scp11). Retain the current stage through each exchange. |
| Protect OSDP traffic | `osdp_sc` | [OSDP Secure Channel](/rust/osdp-sc/) authenticates the supplied prefix and ciphertext. Your transport owns framing and retransmission. |

## Link the installed host ABI

Use the [host ABI instructions](/ffi/#rust-host-abi) for the library search path, ABI checks and raw `ffi.rs` declarations. Compile the helper modules you need beside `ffi.rs`. A raw declaration tells Rust how to call a symbol. The selected native build still determines whether that operation is available. These names refer to files in `bindings/rust/`. The native archive selected by Cargo has a separate build configuration.

| Workflow | Host helper modules | Caller responsibilities |
| --- | --- | --- |
| Compute a digest, checksum or MAC | `hashing`, `mac` | Hash the exact message bytes. Use a keyed MAC to authenticate a message and check its tag with the verifier. |
| Derive or wrap keys | `kdf`, `wrap` | Give each key a purpose-specific label. Keep the key-encryption key separate from the traffic key. |
| Encrypt data | `aead`, `cipher`, `gcm`, `siv`, `stream_cipher` | Select the protocol's mode. Check key size, nonce and tag length before starting. |
| Verify signatures or compute curve points | `asymmetric` | Check the public key's origin. Use the returned work budget for subsequent point operations. |
| Generate random bytes | `drbg` | Supply fresh entropy at initialization and reseeding. |
| Exchange protected smart card commands | `scp_aes`, `scp_tdea` | Choose the protocol negotiated with the card and keep its state for the exchange. |
| Establish a reader channel | `osdp` | Supply fresh challenges. Preserve the serialized command for retries. |
| Parse fields and signed objects | `parse`, `apdu`, `der`, `tlv`, `cms`, `lds`, `gzip` | Supply explicit limits and keep source bytes alive for borrowed offsets and views. |
| Read identifiers and card objects | `aamva`, `identity`, `piv_security`, `twic_ccl` | Keep object framing and profile explicit. Check list freshness separately. |
| Verify transcripts and trust | `scp11`, `validation` | Preserve the sent command bytes, trust sources and time. Require the documented successful decision. |

For direct calls, keep buffers and callback contexts valid for the required lifetime. Prevent Rust panics from unwinding across the C boundary. Run the [installed client matrix](/ffi/#interop-examples) when changing the shared library.

### Try the standalone host modules together

The [standalone reference](/rustdoc/tiny_crypto_host/) groups functions by
module. Here the Rust executable links the shared library directly. Build
the full host profile from the repository root and copy the modules into a
temporary directory.

```sh
demo=$(mktemp -d)
cmake -S . -B "$demo/build" -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_TARGET=full
cmake --build "$demo/build" --target tiny-crypto-c-ffi
cp bindings/rust/*.rs "$demo/"
```

Save the next three blocks in order in `$demo/main.rs`. The keys, nonces
and challenges are public test values. In a real application, use secret
keys, fresh challenges and a unique GCM nonce for every packet under a key.

#### Derive two keys and check a protected packet

A key that protects a stored record has a different purpose from a key that
encrypts network traffic. Use a different HKDF label for each purpose.
Wrap the traffic key, recover it and use it to open the original packet.

```rust
#[path = "host.rs"]
pub mod host;
use host::*;

use hashing::Algorithm::Sha256;
use parse::Error;

fn packet() -> Result<(), Error> {
    let secret = [0x44; 32];
    let mut traffic = [0; 16];
    let mut storage = [0; 16];
    kdf::hkdf_derive(Sha256, b"demo", &secret, b"traffic", &mut traffic)?;
    kdf::hkdf_derive(Sha256, b"demo", &secret, b"storage", &mut storage)?;

    let mut record = [0; 24];
    let mut recovered = [0; 16];
    let wrapped = wrap::Mode::Kw.wrap(&storage, &traffic, &mut record)?;
    let key = wrap::Mode::Kw.unwrap(&storage, wrapped, &mut recovered)?;

    let nonce = [1; 12];
    let mut text = *b"hello";
    let mut tag = [0; 16];
    let sender = aead::Aead::new(aead::Mode::Gcm, &traffic);
    sender.seal_in_place(&nonce, b"v1", &mut text, &mut tag)?;
    let receiver = aead::Aead::new(aead::Mode::Gcm, key);
    receiver.open_in_place(&nonce, b"v1", &mut text, &tag)?;
    assert_eq!(&text, b"hello");
    Ok(())
}
```

#### Verify a signed message and an authenticated record

The first check uses the P-256 public key and signature for `sample` from
RFC 6979 Appendix A.2.5. Hash the original message once. The verifier
expects the 32-byte digest and the two 32-byte signature integers joined
in order. The second check uses a separate shared secret for HMAC. Changing
one letter of the message should cause verification to fail.

```rust
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn signatures() -> Result<(), Error> {
    let public = hex(concat!(
        "04",
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    ));
    let signature = hex(concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ));
    let mut digest = [0; 32];
    let value = Sha256.digest(b"sample", &mut digest)?;
    asymmetric::Curve::P256.verify_ecdsa(&public, value, &signature)?;

    let key = [0x65; 32];
    let algorithm = mac::Algorithm::HmacSha256;
    let policy = mac::TagPolicy::Default;
    let mut tag = [0; 32];
    algorithm.generate(&key, b"sample", policy, &mut tag)?;
    algorithm.verify(&key, b"sample", policy, &tag)?;
    assert_eq!(algorithm.verify(&key, b"Sample", policy, &tag),
               Err(Error(ffi::TC_FFI_INVALID)));
    Ok(())
}
```

#### Check an AES counter stream and establish a reader channel

The AES counter-mode example uses the first block from NIST SP 800-38A
Appendix F.5.1. Split the block after byte three. The cipher must remember
its place so the two calls together produce the published ciphertext.
This mode supplies confidentiality alone. Use the authentication method
specified by your protocol.

The last function connects both ends of an [OSDP exchange](/rust/osdp-sc/).
The controller checks the peripheral's proof, then the peripheral checks
the controller's proof. Verify the initial response MAC before sending
the first command.

```rust
fn counter_stream() -> Result<(), Error> {
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let mut data = hex("6bc1bee22e409f96e93d7e117393172a");
    let mut ctr = cipher::Cipher::new(cipher::Mode::AesCtr, cipher::Direction::Encrypt, &key)?;
    ctr.set_iv(&iv)?;
    ctr.update(&mut data[..3])?;
    ctr.update(&mut data[3..])?;
    assert_eq!(data, hex("874d6191b620e3261bef6864990db6ce"));
    Ok(())
}

fn channel() -> Result<(), Error> {
    let key = osdp::Key::Provisioned(&[0x87; 16]);
    let acu = osdp::AcuChallenge::start(key, &[1; 8])?;
    let (pd, proof) = osdp::PdChallenge::start(key, &[1; 8], &[2; 8])?;
    let (acu, response) = acu.verify(&[2; 8], &proof)?;
    let (mut pd, rmac) = pd.complete(&response)?;
    let mut acu = acu.complete(&rmac)?;
    let prefix = [0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69];
    let mut wire = [0; 16];
    let mut clear = [0; 16];
    let (encrypted, tag) = acu.seal(&prefix, b"abc", &mut wire)?;
    assert_eq!(pd.open(&prefix, encrypted, &tag, &mut clear)?, b"abc");
    Ok(())
}

fn main() -> Result<(), Error> {
    assert!(ffi::layouts_match(), "Rebuild both sides from the same revision");
    packet()?;
    signatures()?;
    counter_stream()?;
    channel()?;
    println!("All four host checks passed");
    Ok(())
}
```

In the same Linux or macOS shell, compile and run the program.

```sh
rustc --edition=2021 "$demo/main.rs" -L "native=$demo/build" \
  -l dylib=tiny-crypto-c-ffi -o "$demo/check"
LD_LIBRARY_PATH="$demo/build" DYLD_LIBRARY_PATH="$demo/build" "$demo/check"
```

Expect `All four host checks passed`. If you get `Error(3)`
(`TC_FFI_UNSUPPORTED`), check whether
the installed library enables the selected operations, directions and
key sizes. The helpers clear their private state on drop. Clear any
application-owned secret buffers after their last use.
