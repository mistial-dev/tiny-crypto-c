<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Generate random bytes in Rust

A deterministic random bit generator (DRBG) expands a secret seed and
updates its state on each request. The `Entropy` trait serves two purposes
here. First, the operating system supplies fresh bytes to seed the generator.
Then the generator itself supplies bytes to a function that accepts any
`Entropy` implementation.

## Generate a challenge and fill a larger buffer

From the directory containing the `tiny-crypto-c` checkout, create a sibling
project on Linux or macOS. The program reads `/dev/urandom` for its seed and
nonce. The `full` feature includes HMAC_DRBG with SHA-256. A smaller build
can select `drbg-hmac-sha256`.

```sh
cargo new random-example
cd random-example
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features full
```

Save the program in `src/main.rs` and run `cargo run`. The first request
requires a fresh seed for a 32-byte challenge. The next asks for one byte
over the 65,536-byte request limit. After checking the error, the example
reseeds explicitly and fills the entire buffer in two requests.

```rust
use std::{fs::File, io::Read};
use tiny_crypto_rust::{
    drbg::{hmac, Options, PredictionResistance, MAX_REQUEST_BYTES},
    Entropy, EntropyError, Error,
};

struct OsEntropy(File);

impl Entropy for OsEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.0.read_exact(output).map_err(|_| EntropyError)
    }
}

fn draw_sample(source: &mut impl Entropy, output: &mut [u8; 16]) -> Result<(), Error> {
    source.fill(output).map_err(|_| Error::Entropy)
}

fn run(challenge: &mut [u8; 32], batch: &mut [u8], sample: &mut [u8; 16]) -> Result<(), Error> {
    let mut os = OsEntropy(File::open("/dev/urandom").map_err(|_| Error::Entropy)?);
    let options = Options {
        personalization: b"reader demo",
        prediction_resistance: true,
        ..Options::default()
    };
    let mut rng = hmac::Sha256::instantiate(&mut os, options)?;
    rng.generate(challenge, b"challenge", PredictionResistance::Required)?;
    println!("Generated {} bytes", challenge.len());

    match rng.generate(batch, &[], PredictionResistance::Automatic) {
        Err(Error::Limit) => println!("Single request too large"),
        Err(error) => return Err(error),
        Ok(()) => return Err(Error::Invalid),
    }
    rng.reseed(b"next batch")?;
    rng.fill(batch).map_err(|_| Error::Entropy)?;
    draw_sample(&mut rng, sample)?;
    println!("Filled {} bytes", batch.len());
    Ok(())
}

fn main() -> Result<(), Error> {
    let mut challenge = [0u8; 32];
    let mut batch = vec![0u8; MAX_REQUEST_BYTES + 1];
    let mut sample = [0u8; 16];
    let result = run(&mut challenge, &mut batch, &mut sample);
    challenge.fill(0);
    batch.fill(0);
    sample.fill(0);
    result
}
```

Expect `Generated 32 bytes`, `Single request too large` and
`Filled 65537 bytes`. `Error::Limit` leaves the generator and destination
unchanged. `Entropy::fill` splits this buffer into 65,536 bytes and one byte.
It reports a single `EntropyError` if the fill fails. Discard the whole
buffer on failure. Use `generate` when you need the detailed cause.

## Pass the generator to another function

`draw_sample` accepts a mutable borrow of the generator and fills a 16-byte
array. Passing `&mut rng` gives the function exclusive use of the generator
for that call. The generator in turn borrows `os` until it drops. Its
destructor clears the internal state and releases that borrow. The output
buffers belong to `main`, which resets them after `run` returns.

On a different platform, replace `OsEntropy` with an implementation that
fills the entire slice from a secure platform source or returns
`Err(EntropyError)`. Avoid panicking inside a callback.

## Decide when to reseed

The personalization label `reader demo` applies to this generator. The
additional input `challenge` applies to one request. Both labels can be
public. The OS supplies the secret seed.

Set `prediction_resistance` in `Options` to permit a fresh reseed before
a particular request. Choose `PredictionResistance::Required` for that
request. `Automatic` follows the configured `reseed_interval`, which counts
requests, including each chunk of a large fill. The default is 2^48.
`reseed` draws fresh entropy immediately, here with the additional input
`next batch`. If the source fails, fix it before retrying. A primitive
failure invalidates the generator. Drop it and instantiate a new one.

## Choose the mechanism

The constructors live in `tiny_crypto_rust::drbg`. The enabled operations
determine which constructors your build exposes.

| Mechanism | Constructor |
| --- | --- |
| HMAC_DRBG | `hmac::Sha256::instantiate` |
| Hash_DRBG | `hash::Sha256::instantiate` |
| CTR_DRBG | `ctr::Aes256::instantiate_with_df` |

Hash and HMAC support SHA-1 and SHA-2 digests through SHA-512.
CTR offers `Aes128`, `Aes192` and `Aes256`. Leave `Options::entropy_bytes`
at `None` to use the mechanism's minimum and `nonce` empty to draw it when
needed. `instantiate_without_df` requires an empty nonce and exactly the
AES key length plus 16 bytes of entropy. That same size caps each
personalization or additional input.
