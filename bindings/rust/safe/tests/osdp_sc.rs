// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "osdp-sc")]

use tiny_crypto_rust::osdp_sc::{
    ciphertext_size, AcuChallenge, Channel, Error, Key, PdChallenge, SessionStorage,
};

const ACU_RANDOM: [u8; 8] = [0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7];
const PD_RANDOM: [u8; 8] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7];

fn establish<'session>(
    acu: &'session mut SessionStorage,
    pd: &'session mut SessionStorage,
    key: Key<'_>,
) -> (Channel<'session>, Channel<'session>) {
    let acu = AcuChallenge::start(acu, key, &ACU_RANDOM).unwrap();
    let (pd, pd_proof) = PdChallenge::start(pd, key, &ACU_RANDOM, &PD_RANDOM).unwrap();
    let (acu, acu_proof) = acu.verify(&PD_RANDOM, &pd_proof).unwrap();
    let (pd, initial_rmac) = pd.complete(&acu_proof).unwrap();
    (acu.complete(&initial_rmac).unwrap(), pd)
}

#[test]
fn authenticates_an_application_encoded_prefix() {
    let mut acu = SessionStorage::new();
    let mut pd = SessionStorage::new();
    let (mut acu, mut pd) = establish(&mut acu, &mut pd, Key::Installation);
    let prefix = [0x53, 0, 0x0e, 0, 0x0f, 2, 0x15, 0x60];
    let (ciphertext, tag) = acu.seal(&prefix, &[], &mut []).unwrap();
    assert!(ciphertext.is_empty());
    assert_eq!(tag, [0x69, 0xbd, 0xc6, 0x54]);
    assert_eq!(pd.open(&prefix, ciphertext, &tag, &mut []).unwrap(), b"");
}

#[test]
fn detached_encryption_preserves_state_when_the_buffer_is_short() {
    let mut acu = SessionStorage::new();
    let mut pd = SessionStorage::new();
    let (mut acu, mut pd) = establish(&mut acu, &mut pd, Key::Provisioned(&[0x87; 16]));
    assert!(!acu.uses_installation_key());
    assert!(!pd.uses_installation_key());
    let prefix = b"application prefix";
    let data = b"data";
    let mut ciphertext = [0xa5; 16];
    let mut plaintext = [0xa5; 16];
    assert_eq!(ciphertext_size(data.len()).unwrap(), ciphertext.len());
    assert_eq!(
        acu.seal(prefix, data, &mut ciphertext[..15]),
        Err(Error::BufferTooSmall),
    );
    assert_eq!(ciphertext, [0xa5; 16]);
    let (encrypted, tag) = acu.seal(prefix, data, &mut ciphertext).unwrap();
    assert_eq!(
        pd.open(prefix, encrypted, &tag, &mut plaintext[..15]),
        Err(Error::BufferTooSmall),
    );
    assert_eq!(plaintext, [0xa5; 16]);
    assert_eq!(
        pd.open(prefix, encrypted, &tag, &mut plaintext).unwrap(),
        data
    );
}

#[test]
fn changed_tag_clears_the_channel_without_publishing_plaintext() {
    let mut acu = SessionStorage::new();
    let mut pd = SessionStorage::new();
    let (mut acu, mut pd) = establish(&mut acu, &mut pd, Key::Installation);
    let mut ciphertext = [0; 16];
    let mut plaintext = [0xa5; 16];
    let (encrypted, mut tag) = acu.seal(b"prefix", b"data", &mut ciphertext).unwrap();
    tag[0] ^= 1;
    assert_eq!(
        pd.open(b"prefix", encrypted, &tag, &mut plaintext),
        Err(Error::Authentication),
    );
    assert_eq!(plaintext, [0xa5; 16]);
    assert!(!pd.uses_installation_key());
    tag[0] ^= 1;
    assert_eq!(
        pd.open(b"prefix", encrypted, &tag, &mut plaintext),
        Err(Error::State)
    );
}

#[test]
fn rejects_a_peer_with_the_wrong_scbk() {
    let mut acu = SessionStorage::new();
    let mut pd = SessionStorage::new();
    let acu = AcuChallenge::start(&mut acu, Key::Provisioned(&[0x51; 16]), &ACU_RANDOM).unwrap();
    let (_, proof) = PdChallenge::start(
        &mut pd,
        Key::Provisioned(&[0x98; 16]),
        &ACU_RANDOM,
        &PD_RANDOM,
    )
    .unwrap();
    assert!(matches!(
        acu.verify(&PD_RANDOM, &proof),
        Err(Error::Authentication)
    ));
}

#[test]
fn acu_rejects_a_modified_initial_response_mac() {
    let mut acu_storage = SessionStorage::new();
    let mut pd_storage = SessionStorage::new();
    let acu = AcuChallenge::start(&mut acu_storage, Key::Installation, &ACU_RANDOM).unwrap();
    let (pd, pd_proof) =
        PdChallenge::start(&mut pd_storage, Key::Installation, &ACU_RANDOM, &PD_RANDOM).unwrap();
    let (acu, acu_proof) = acu.verify(&PD_RANDOM, &pd_proof).unwrap();
    let (_, mut initial_rmac) = pd.complete(&acu_proof).unwrap();
    initial_rmac[15] ^= 1;
    assert!(matches!(
        acu.complete(&initial_rmac),
        Err(Error::Authentication)
    ));
    // A failed finish releases and clears the caller's storage.
    AcuChallenge::start(&mut acu_storage, Key::Installation, &ACU_RANDOM).unwrap();
}
