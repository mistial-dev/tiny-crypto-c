// SPDX-License-Identifier: GPL-2.0-or-later
//! Translation of the selected capabilities into native options.

use crate::registry::*;
use std::collections::{BTreeMap, BTreeSet};

/// What the selection contributes to the build report and Cargo metadata.
pub struct Resolved {
    pub report: Vec<(&'static str, serde_json::Value)>,
    /// `key=value` lines for dependent build scripts.
    pub metadata: Vec<String>,
}

/// The resolved selection and the RSA widths the registry declares.
pub struct Input<'a> {
    pub selected: &'a BTreeSet<String>,
    pub native: &'a BTreeSet<&'a str>,
    pub capabilities: &'a BTreeMap<String, Capability>,
    pub rsa_widths: &'a [u16],
    pub verify_only_widths: &'a [u16],
}

pub fn assemble(input: Input<'_>, options: &mut BTreeMap<String, String>) -> Resolved {
    let Input {
        selected,
        native,
        capabilities,
        rsa_widths,
        verify_only_widths,
    } = input;
    let mut metadata = Vec::new();
    let piv_proof_algorithms: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("piv-key-proof-"))
        .collect();
    let twic_nexgen_padding: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("twic-nexgen-key-proof-rsa2048-"))
        .collect();
    let twic_nexgen_ecdsa_p384 = selected.contains("twic-nexgen-key-proof-ecdsa-p384");
    let mut tlv_profiles: BTreeMap<_, Vec<_>> = [
        "header", "read", "cursor", "tree", "walk", "stream", "encode",
    ]
    .into_iter()
    .map(|operation| (operation, Vec::new()))
    .collect();
    for selector in selected.iter().filter_map(|id| id.strip_prefix("tlv-")) {
        let (operation, profile) = selector.split_once('-').expect("TLV operation and profile");
        tlv_profiles
            .get_mut(operation)
            .expect("unknown TLV operation")
            .push(profile);
    }
    let der_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("der-"))
        .collect();
    let (lds_hashes, lds_operations): (Vec<_>, Vec<_>) = selected
        .iter()
        .filter_map(|id| id.strip_prefix("lds-"))
        .map(|name| name.strip_prefix("hash-check-").unwrap_or(name))
        .partition(|name| name.starts_with("sha"));
    let crl_prepare_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-crl-prepare-"))
        .filter(|name| name.starts_with("sha"))
        .collect();
    let crl_source_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-crl-prepare-source-"))
        .collect();
    let piv_security_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("piv-security-digest-"))
        .collect();
    let ocsp_request_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-ocsp-request-from-certificate-"))
        .collect();
    let cms_digest_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-verify-digest-"))
        .collect();
    let cms_content_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-verify-content-"))
        .collect();
    let cms_signer_path_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-signer-path-"))
        .collect();
    let cms_signed_data_path_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-signed-data-path-"))
        .collect();
    let x509_name_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-name-"))
        .collect();
    let x509_extension_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-extension-"))
        .collect();
    let x509_native_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-signature-native-"))
        .collect();
    let x509_signature_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-signature-"))
        .filter(|operation| !operation.starts_with("native-"))
        .collect();
    let x509_key_types: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-public-key-"))
        .collect();
    let x509_time_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-time-"))
        .collect();
    let ccl_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("twic-ccl-"))
        .collect();
    let piv_commands: Vec<_> = selected
        .iter()
        .filter_map(|id| capabilities[id].piv_command.as_deref())
        .collect();
    let credential_formats: Vec<_> = selected
        .iter()
        .filter(|id| {
            ["aamva-", "fascn-", "twic-uuid-", "twic-tpk-"]
                .iter()
                .any(|prefix| id.starts_with(prefix))
        })
        .map(String::as_str)
        .collect();
    let mut aes_modes: BTreeMap<_, BTreeSet<_>> = AES_MODES
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in selected {
        if let Some(aes) = &capabilities[id].aes_mode {
            assert!(
                matches!(aes.width, 128 | 192 | 256),
                "invalid AES width in {id}"
            );
            aes_modes
                .get_mut(aes.operation.as_str())
                .expect("invalid AES operation")
                .insert(aes.width);
        }
    }
    let mut des_modes: BTreeMap<_, BTreeSet<_>> = DES_MODES
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in selected {
        if let Some(des) = &capabilities[id].des_mode {
            assert!(
                matches!(des.width, 8 | 16 | 24),
                "invalid DES width in {id}"
            );
            des_modes
                .get_mut(des.operation.as_str())
                .expect("invalid DES operation")
                .insert(des.width);
        }
    }
    let mut ec_curves: BTreeMap<_, BTreeSet<_>> = EC_CURVE_MASKS
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in selected {
        if let Some(ec) = &capabilities[id].ec {
            assert!(
                matches!(ec.curve, 192 | 256 | 384 | 521 | 1256 | 1384 | 1512),
                "invalid EC curve in {id}"
            );
            ec_curves
                .get_mut(ec.operation.as_str())
                .expect("invalid EC operation")
                .insert(ec.curve);
            if let Some(hash) = ec.hash {
                assert_eq!(ec.operation, "SIGN_RFC6979", "unexpected hash for {id}");
                ec_curves
                    .get_mut(format!("RFC6979_SHA{hash}").as_str())
                    .expect("invalid RFC 6979 hash")
                    .insert(ec.curve);
            }
        }
    }

    if selected.contains("scp11-gp-certificates-core")
        || selected.contains("scp11-x509-certificates-core")
    {
        let supported: Vec<_> = selected
            .iter()
            .filter_map(|id| {
                let name = id.strip_suffix("-ecdh")?;
                selected.contains(&format!("scp11-{name}-core")).then(|| {
                    capabilities[id]
                        .ec
                        .as_ref()
                        .expect("SCP11 ECDH curve")
                        .curve
                })
            })
            .collect();
        for operation in ["VERIFY", "VALIDATE"] {
            ec_curves.get_mut(operation).unwrap().extend(&supported);
        }
    }
    let mut iso9797_masks: BTreeMap<_, u8> = ISO9797_VARIANTS
        .iter()
        .flat_map(|variant| {
            ["GENERATE"]
                .iter()
                .chain(&ISO9797_DIRECTIONS)
                .map(move |direction| (format!("{variant}_{direction}"), 0))
        })
        .collect();
    for id in selected {
        if let Some(mac) = &capabilities[id].iso9797 {
            assert!(
                ISO9797_VARIANTS.contains(&mac.variant.as_str()),
                "invalid ISO 9797 variant in {id}"
            );
            assert!(
                ISO9797_DIRECTIONS.contains(&mac.direction.as_str()),
                "invalid ISO 9797 direction in {id}"
            );
            assert!(mac.padding < 3, "invalid ISO 9797 padding in {id}");
            *iso9797_masks
                .get_mut(&format!("{}_{}", mac.variant, mac.direction))
                .expect("invalid ISO 9797 variant and direction") |= 1 << mac.padding;
        }
    }
    let rsa_keygen: BTreeSet<_> = selected
        .iter()
        .filter_map(|id| capabilities[id].rsa_keygen)
        .collect();
    assert!(rsa_keygen.iter().all(|width| rsa_widths.contains(width)));
    let mut rsa_use: BTreeMap<_, BTreeSet<_>> = [
        "RAW_PUBLIC",
        "RAW_PRIVATE",
        "VALIDATE_KEY",
        "VALIDATE_CRT",
        "DERIVE_CRT",
        "ENCODE_V15_SHA1",
        "ENCODE_V15_SHA224",
        "ENCODE_V15_SHA256",
        "ENCODE_V15_SHA384",
        "ENCODE_V15_SHA512",
        "VERIFY_V15_SHA1",
        "VERIFY_V15_SHA224",
        "VERIFY_V15_SHA256",
        "VERIFY_V15_SHA384",
        "VERIFY_V15_SHA512",
        "VERIFY_V15_PREPARED_SHA1",
        "VERIFY_V15_PREPARED_SHA224",
        "VERIFY_V15_PREPARED_SHA256",
        "VERIFY_V15_PREPARED_SHA384",
        "VERIFY_V15_PREPARED_SHA512",
        "SIGN_V15_FULL_SHA1",
        "SIGN_V15_FULL_SHA224",
        "SIGN_V15_FULL_SHA256",
        "SIGN_V15_FULL_SHA384",
        "SIGN_V15_FULL_SHA512",
        "SIGN_V15_CRT_SHA1",
        "SIGN_V15_CRT_SHA224",
        "SIGN_V15_CRT_SHA256",
        "SIGN_V15_CRT_SHA384",
        "SIGN_V15_CRT_SHA512",
    ]
    .into_iter()
    .map(|operation| (operation, BTreeSet::new()))
    .collect();
    for id in selected {
        if let Some(selection) = &capabilities[id].rsa_use {
            assert!(
                rsa_widths.contains(&selection.width)
                    && (!verify_only_widths.contains(&selection.width)
                        || selection.operation.starts_with("VERIFY_")),
                "invalid RSA width in {id}"
            );
            rsa_use
                .get_mut(selection.operation.as_str())
                .expect("invalid RSA operation")
                .insert(selection.width);
        }
    }
    let mut rsa_padding_pairs: BTreeMap<_, BTreeSet<_>> = capabilities
        .values()
        .filter_map(|entry| entry.rsa_padding.as_ref())
        .map(|item| (item.option.as_str(), BTreeSet::new()))
        .collect();
    for entry in selected
        .iter()
        .filter_map(|id| capabilities[id].rsa_padding.as_ref())
    {
        rsa_padding_pairs
            .get_mut(entry.option.as_str())
            .expect("unknown RSA padding option")
            .insert(entry.pair.as_str());
    }
    let twic_pss_width = twic_nexgen_padding.contains(&"pss").then_some("2048");
    for width in piv_proof_algorithms
        .iter()
        .filter_map(|algorithm| algorithm.strip_prefix("rsa")?.strip_suffix("-pss"))
        .chain(twic_pss_width)
    {
        rsa_padding_pairs
            .get_mut(format!("PSS_ENCODE_{width}_PAIRS").as_str())
            .expect("unknown PIV RSA-PSS width")
            .insert("sha256-mgf1-sha256");
    }
    for (operation, widths) in &aes_modes {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_AES_{operation}_WIDTHS"), mask);
    }
    for (operation, widths) in &des_modes {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(|width| match width {
                    8 => "des",
                    16 => "tdea2",
                    24 => "tdea3",
                    _ => unreachable!("DES width checked while resolving capabilities"),
                })
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_DES_BINDING_{operation}_WIDTHS"), mask);
    }
    for (selection, mask) in &iso9797_masks {
        options.insert(
            format!("TINY_CRYPTO_DES_ISO9797_{selection}_PADDINGS"),
            ISO9797_PADDING_PRESETS[*mask as usize].to_owned(),
        );
    }
    let cs2 = native.contains("TC_PIV_SM_ENABLE_RAW_CS2");
    let cs7 = native.contains("TC_PIV_SM_ENABLE_RAW_CS7");
    let mut dynamic_widths: BTreeSet<_> = aes_modes
        .iter()
        .filter(|(operation, _)| operation.starts_with("DYNAMIC_"))
        .flat_map(|(_, widths)| widths.iter().copied())
        .collect();
    dynamic_widths.extend(
        [cs2.then_some(128), cs7.then_some(256)]
            .into_iter()
            .flatten(),
    );
    if !dynamic_widths.is_empty() {
        let widths = dynamic_widths
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("-");
        options.insert("TINY_CRYPTO_AES_DYNAMIC_WIDTHS".to_owned(), widths);
    }
    for protocol in ["scp03", "scp11"] {
        let widths = ["128", "192", "256"]
            .into_iter()
            .filter(|width| selected.contains(&format!("{protocol}-aes{width}-core")))
            .collect::<Vec<_>>();
        if !widths.is_empty() {
            options.insert(
                format!("TINY_CRYPTO_{}_AES_WIDTHS", protocol.to_uppercase()),
                widths.join("-"),
            );
        }
    }
    if selected.contains("scp11-core") {
        let curves = [
            "p256",
            "p384",
            "p521",
            "brainpool-p256",
            "brainpool-p384",
            "brainpool-p512",
        ]
        .into_iter()
        .filter(|curve| selected.contains(&format!("scp11-{curve}-core")))
        .collect::<Vec<_>>();
        assert!(
            !curves.is_empty(),
            "SCP11 requires at least one scp11 curve feature"
        );
        assert!(
            ["scp11a", "scp11b", "scp11c"]
                .iter()
                .any(|variant| selected.contains(*variant)),
            "SCP11 requires at least one variant feature"
        );
        assert!(
            options.contains_key("TINY_CRYPTO_SCP11_AES_WIDTHS"),
            "SCP11 requires at least one scp11 AES width feature"
        );
        options.insert("TINY_CRYPTO_SCP11_CURVES".to_owned(), curves.join("+"));
    }
    for (operation, curves) in &ec_curves {
        let mut curves = curves.clone();
        if matches!(*operation, "PUBLIC" | "ECDH") {
            curves.extend(
                [cs2.then_some(256), cs7.then_some(384)]
                    .into_iter()
                    .flatten(),
            );
        }
        let mask = if curves.is_empty() {
            "none".to_owned()
        } else {
            curves
                .iter()
                .map(|curve| match curve {
                    192 | 256 | 384 | 521 => format!("p{curve}"),
                    1256 => "brainpool-p256".to_owned(),
                    1384 => "brainpool-p384".to_owned(),
                    1512 => "brainpool-p512".to_owned(),
                    _ => unreachable!("EC curve checked while resolving capabilities"),
                })
                .collect::<Vec<_>>()
                .join("+")
        };
        options.insert(format!("TINY_CRYPTO_EC_{operation}_CURVES"), mask);
    }
    if !rsa_keygen.is_empty() {
        options.insert(
            "TINY_CRYPTO_RSA_GENERATE_BITS".to_owned(),
            rsa_keygen
                .iter()
                .map(|width| format!("r{width}"))
                .collect::<Vec<_>>()
                .join("-"),
        );
    }
    for (operation, widths) in &rsa_use {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(|width| format!("r{width}"))
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_RSA_{operation}_BITS"), mask);
    }
    for (option, pairs) in &rsa_padding_pairs {
        let value = if pairs.is_empty() {
            "none".to_owned()
        } else {
            pairs.iter().copied().collect::<Vec<_>>().join("+")
        };
        options.insert(format!("TINY_CRYPTO_RSA_{option}"), value);
    }
    for (operation, profiles) in &tlv_profiles {
        let value = if profiles.is_empty() {
            "none".to_owned()
        } else {
            profiles.join("+")
        };
        options.insert(
            format!(
                "TINY_CRYPTO_TLV_{}_PROFILES",
                operation.to_ascii_uppercase()
            ),
            value,
        );
    }
    options.insert(
        "TINY_CRYPTO_DER_OPERATIONS".to_owned(),
        if der_operations.is_empty() {
            "none".to_owned()
        } else {
            der_operations.join("+")
        },
    );
    for (option, selections) in [
        ("TINY_CRYPTO_PIV_COMMAND_OPERATIONS", &piv_commands),
        ("TINY_CRYPTO_X509_TIME_OPERATIONS", &x509_time_operations),
        ("TINY_CRYPTO_X509_PUBLIC_KEY_TYPES", &x509_key_types),
        (
            "TINY_CRYPTO_X509_NATIVE_OPERATIONS",
            &x509_native_operations,
        ),
        (
            "TINY_CRYPTO_X509_SIGNATURE_OPERATIONS",
            &x509_signature_operations,
        ),
        ("TINY_CRYPTO_X509_NAME_OPERATIONS", &x509_name_operations),
        (
            "TINY_CRYPTO_X509_EXTENSION_OPERATIONS",
            &x509_extension_operations,
        ),
        ("TINY_CRYPTO_TWIC_CCL_OPERATIONS", &ccl_operations),
        ("TINY_CRYPTO_LDS_OPERATIONS", &lds_operations),
        (
            "TINY_CRYPTO_CMS_VERIFY_DIGEST_HASH_ALGORITHMS",
            &cms_digest_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_VERIFY_CONTENT_HASH_ALGORITHMS",
            &cms_content_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_SIGNER_PATH_HASH_ALGORITHMS",
            &cms_signer_path_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS",
            &cms_signed_data_path_hashes,
        ),
        ("TINY_CRYPTO_LDS_HASH_CHECK_ALGORITHMS", &lds_hashes),
        (
            "TINY_CRYPTO_PIV_SECURITY_DIGEST_HASH_ALGORITHMS",
            &piv_security_hashes,
        ),
        (
            "TINY_CRYPTO_X509_CRL_PREPARE_HASH_ALGORITHMS",
            &crl_prepare_hashes,
        ),
        (
            "TINY_CRYPTO_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS",
            &crl_source_hashes,
        ),
        (
            "TINY_CRYPTO_X509_OCSP_REQUEST_HASH_ALGORITHMS",
            &ocsp_request_hashes,
        ),
    ] {
        options.insert(
            option.to_owned(),
            if selections.is_empty() {
                "none".to_owned()
            } else {
                selections.join("+")
            },
        );
    }
    options.insert(
        "TINY_CRYPTO_CREDENTIAL_FORMAT_OPERATIONS".to_owned(),
        if credential_formats.is_empty() {
            "none".to_owned()
        } else {
            credential_formats.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_PIV_KEY_PROOF_ALGORITHMS".to_owned(),
        if piv_proof_algorithms.is_empty() {
            "none".to_owned()
        } else {
            piv_proof_algorithms.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_TWIC_NEXGEN_KEY_PROOF_PADDING".to_owned(),
        if twic_nexgen_padding.is_empty() {
            "none".to_owned()
        } else {
            twic_nexgen_padding.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_TWIC_NEXGEN_KEY_PROOF_ECDSA_P384".to_owned(),
        if twic_nexgen_ecdsa_p384 { "ON" } else { "OFF" }.to_owned(),
    );
    options.insert(
        "TINY_CRYPTO_X509_EXPOSE_CERTIFICATE_READ".to_owned(),
        if selected.contains("x509-certificate-read")
            || !piv_proof_algorithms.is_empty()
            || !twic_nexgen_padding.is_empty()
            || twic_nexgen_ecdsa_p384
        {
            "ON"
        } else {
            "OFF"
        }
        .to_owned(),
    );
    for (operation, widths) in &aes_modes {
        if !widths.is_empty() {
            metadata.push(format!("aes_{}=1", operation.to_ascii_lowercase()));
        }
    }
    for (operation, widths) in &des_modes {
        if !widths.is_empty() {
            metadata.push(format!("des_{}=1", operation.to_ascii_lowercase()));
        }
    }
    metadata.push(format!(
        "rsa_widths={}",
        rsa_widths
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    ));
    metadata.push(format!("rsa_keygen={}", u8::from(!rsa_keygen.is_empty())));
    for (operation, widths) in &rsa_use {
        if !widths.is_empty() {
            metadata.push(format!("rsa_{}=1", operation.to_ascii_lowercase()));
        }
    }
    metadata.push(format!(
        "ec_enabled={}",
        u8::from(ec_curves.values().any(|curves| !curves.is_empty()))
    ));
    for (operation, curves) in &ec_curves {
        if !curves.is_empty() {
            metadata.push(format!("ec_{}=1", operation.to_ascii_lowercase()));
        }
    }
    let report = vec![
        ("aes_operation_widths", serde_json::json!(aes_modes)),
        ("des_operation_key_bytes", serde_json::json!(des_modes)),
        ("iso9797_padding_masks", serde_json::json!(iso9797_masks)),
        ("ec_operation_curves", serde_json::json!(ec_curves)),
        ("rsa_keygen_bits", serde_json::json!(rsa_keygen)),
        ("rsa_use_bits", serde_json::json!(rsa_use)),
        ("rsa_padding_pairs", serde_json::json!(rsa_padding_pairs)),
        ("tlv_profiles", serde_json::json!(tlv_profiles)),
        ("der_operations", serde_json::json!(der_operations)),
        ("lds_operations", serde_json::json!(lds_operations)),
        ("lds_hash_check_algorithms", serde_json::json!(lds_hashes)),
        (
            "piv_security_digest_algorithms",
            serde_json::json!(piv_security_hashes),
        ),
        ("credential_formats", serde_json::json!(credential_formats)),
        ("piv_commands", serde_json::json!(piv_commands)),
        ("ccl_operations", serde_json::json!(ccl_operations)),
        (
            "x509_time_operations",
            serde_json::json!(x509_time_operations),
        ),
        ("x509_key_types", serde_json::json!(x509_key_types)),
        (
            "x509_signature_operations",
            serde_json::json!(x509_signature_operations),
        ),
        (
            "x509_native_operations",
            serde_json::json!(x509_native_operations),
        ),
        (
            "x509_name_operations",
            serde_json::json!(x509_name_operations),
        ),
        (
            "x509_extension_operations",
            serde_json::json!(x509_extension_operations),
        ),
    ];
    Resolved { report, metadata }
}
