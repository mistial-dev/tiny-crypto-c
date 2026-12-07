// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_rust::osdp_sc::{AcuChallenge, Error, Key, PdChallenge, SessionStorage};

fn main() -> Result<(), Error> {
    // A deployment provisions its base key and gets fresh random values from its RNG.
    let key = Key::Provisioned(&[0x20; 16]);
    let acu_random = [1, 2, 3, 4, 5, 6, 7, 8];
    let pd_random = [9, 10, 11, 12, 13, 14, 15, 16];
    let mut acu_storage = SessionStorage::new();
    let mut pd_storage = SessionStorage::new();
    let acu = AcuChallenge::start(&mut acu_storage, key, &acu_random)?;
    let (pd, pd_proof) = PdChallenge::start(&mut pd_storage, key, &acu_random, &pd_random)?;
    let (acu, acu_proof) = acu.verify(&pd_random, &pd_proof)?;
    let (mut pd, initial_rmac) = pd.complete(&acu_proof)?;
    let mut acu = acu.complete(&initial_rmac)?;

    // The application encodes the bytes to authenticate before the ciphertext.
    let prefix = [0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69];
    let mut ciphertext = [0; 16];
    let mut plaintext = [0; 16];
    let (encrypted, tag) = acu.seal(&prefix, &[1, 2, 3], &mut ciphertext)?;
    assert_eq!(
        pd.open(&prefix, encrypted, &tag, &mut plaintext)?,
        &[1, 2, 3]
    );
    Ok(())
}
