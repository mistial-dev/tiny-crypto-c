// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "scp11-card-core")]

use tiny_crypto_rust::{
    scp11::authorization::{
        AidRule, Authorizations, CertificateExtension, MemoryKind, StoreDataFormat,
    },
    Error,
};

#[test]
fn checks_bf20_command_restrictions() {
    let value = [
        0xe3, 12, 0x90, 5, 0xa0, 0, 0, 1, 0x51, 0xc5, 3, 0x80, 0x20, 1, 0xef, 12, 0x82, 2, 1, 0,
        0x8b, 2, 0, 0xde, 0x8c, 2, 0x7f, 0x49,
    ];
    let rules = Authorizations::parse(&value).unwrap();
    let aid = [0xa0, 0, 0, 1, 0x51, 0x42];
    assert_eq!(rules.check_aid(AidRule::Application, &aid), Ok(()));
    assert_eq!(rules.check_aid(AidRule::Delete, &aid), Err(Error::Invalid));
    assert_eq!(rules.check_privileges([0x80, 0, 1]), Ok(()));
    assert_eq!(rules.check_privileges([0x80, 0x10, 0]), Err(Error::Invalid));
    assert_eq!(rules.check_memory(MemoryKind::Volatile, Some(256)), Ok(()));
    assert_eq!(
        rules.check_memory(MemoryKind::Volatile, Some(257)),
        Err(Error::Invalid)
    );
    assert_eq!(
        rules.check_memory(MemoryKind::Volatile, None),
        Err(Error::Invalid)
    );
    assert_eq!(
        rules.check_store_data(StoreDataFormat::Dgi, &[0, 0xde, 1, 0x42]),
        Ok(())
    );
    assert_eq!(
        rules.check_store_data(StoreDataFormat::Tlv, &[0x7f, 0x49, 0]),
        Ok(())
    );
    assert_eq!(
        rules.check_store_data(StoreDataFormat::Tlv, &[0x53, 1, 0x42]),
        Err(Error::Invalid)
    );
    assert!(matches!(
        Authorizations::parse(&[0xe3, 0, 0xe3, 0]),
        Err(Error::Invalid)
    ));
}

#[test]
fn decodes_critical_scp11_certificate_extensions() {
    let mut oid = [0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0, 0x0a, 2, 0, 1];
    let auth = [0x04, 9, 0xe3, 7, 0x90, 5, 0xa0, 0, 0, 1, 0x51];
    let CertificateExtension::Authorization(rules) =
        CertificateExtension::parse(&oid, true, &auth).unwrap()
    else {
        panic!("expected authorization extension");
    };
    assert_eq!(
        rules.check_aid(AidRule::Application, &[0xa0, 0, 0, 1, 0x51]),
        Ok(())
    );
    oid[11] = 2;
    let subject = [0x04, 3, 0x11, 0x22, 0x33];
    assert!(matches!(
        CertificateExtension::parse(&oid, true, &subject),
        Ok(CertificateExtension::SubjectId(&[0x11, 0x22, 0x33]))
    ));
    assert!(matches!(
        CertificateExtension::parse(&oid, false, &subject),
        Err(Error::Invalid)
    ));
}
