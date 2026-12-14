<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `drbg-hmac-sha256` to generate random bytes with HMAC_DRBG. The generator expands secret seed material into a stream of bytes. Its initial seed and later reseeds come from your platform. Implement `Entropy` for a platform source able to supply the required strength. Return an error if the source cannot fill the entire requested buffer.

## Generate a session key

```rust
use tiny_crypto_rust::{drbg::PredictionResistance, Entropy, Error};

fn fill_key(entropy: &mut impl Entropy, key: &mut [u8; 32]) -> Result<(), Error> {
    use tiny_crypto_rust::drbg::{hmac::Sha256, Options};
    let mut generator = Sha256::instantiate(entropy, Options::default())?;
    generator.generate(key, &[], PredictionResistance::Automatic)
}
```

Here `&[]` means the request supplies no additional input. The default constructor draws the nonce from the entropy source. The generator borrows the source through reseeds. Dropping the generator clears its internal state and releases the borrow. The caller owns the key buffer.

## Keep state across calls

For repeated requests, hold the generator in the enclosing scope. The default policy reseeds at the configured interval. To require a fresh reseed for a particular call, enable prediction resistance in `Options` and use `PredictionResistance::Required`. Propagate any generation error before consuming the destination.
