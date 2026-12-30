// SPDX-License-Identifier: GPL-2.0-or-later
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};

#[path = "buildsys/bindings.rs"]
mod bindings;
#[path = "buildsys/layout.rs"]
mod layout;
#[path = "buildsys/native.rs"]
mod native;
#[path = "buildsys/registry.rs"]
mod registry;
#[path = "buildsys/tuning.rs"]
mod tuning;
use native::{build_native, configure_c_flags, embedded_flags};
use registry::*;
use tuning::NativeTuning;

const CONFIG_ENV: &str = "TINY_CRYPTO_CONFIG";

fn main() {
    for path in [
        "CMakeLists.txt",
        "cmake",
        "src",
        "bindings/rust/sys/capabilities.toml",
        "bindings/rust/sys/build.rs",
        "bindings/rust/sys/buildsys",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-env-changed={CONFIG_ENV}");
    let Capabilities {
        mut capabilities,
        rsa_padding,
    } = toml::from_str(include_str!("capabilities.toml")).expect("invalid capability registry");
    // The registry drives both the native workspace constants and safe cfg values.
    let verify_only_widths = rsa_padding.verify_only_widths.clone();
    // Every width gets the native sizing constants and safe cfg values.
    let rsa_widths = &[&rsa_padding.widths[..], &verify_only_widths[..]].concat();
    assert!(!rsa_widths.is_empty() && rsa_widths.iter().all(|width| *width > 0 && width % 8 == 0));
    rsa_padding.insert_selectors(&mut capabilities);
    let registry: Registry = serde_json::from_str(include_str!("../../../cmake/features.json"))
        .expect("invalid native feature registry");
    let switches: BTreeSet<_> = registry
        .features
        .iter()
        .filter(|option| option.values.is_none() && option.value_set.is_none())
        .map(|option| option.name.as_str())
        .collect();
    for (name, capability) in &capabilities {
        if capability.all || !capability.includes.is_empty() {
            assert!(
                !capability.all || capability.includes.is_empty(),
                "selector alias {name} must choose all or list capabilities"
            );
            assert!(
                capability.switches.is_empty()
                    && capability.aes_mode.is_none()
                    && capability.des_mode.is_none()
                    && capability.iso9797.is_none()
                    && capability.piv_command.is_none()
                    && capability.ec.is_none()
                    && capability.rsa_keygen.is_none()
                    && capability.rsa_use.is_none()
                    && capability.rsa_padding.is_none(),
                "selector alias {name} must only list included capabilities"
            );
            for included in &capability.includes {
                assert!(
                    capabilities
                        .get(included)
                        .is_some_and(|entry| !entry.all && entry.includes.is_empty()),
                    "selector alias {name} must include an atomic capability: {included}"
                );
            }
        }
        for switch in &capability.switches {
            assert!(
                switches.contains(switch.as_str()),
                "unknown native switch {switch}"
            );
        }
    }

    let mut selected: BTreeSet<_> = capabilities
        .iter()
        .filter(|(_, capability)| capability.cargo.unwrap_or(true))
        .map(|(name, _)| name)
        .filter(|name| {
            env::var_os(format!(
                "CARGO_FEATURE_{}",
                name.to_uppercase().replace('-', "_")
            ))
            .is_some()
        })
        .cloned()
        .collect();
    let mut limits = None;
    let mut tuning = BTreeMap::new();
    let mut hardware = BTreeMap::new();
    let mut piv_cite_test_oids = false;
    let mut permitted = None;
    if let Some(path) = env::var_os(CONFIG_ENV).map(PathBuf::from) {
        assert!(path.is_absolute(), "{CONFIG_ENV} must be an absolute path. Set relative = true in .cargo/config.toml to resolve a relative path.");
        println!("cargo:rerun-if-changed={}", path.display());
        let manifest: Manifest =
            toml::from_str(&fs::read_to_string(&path).expect("cannot read tiny-crypto manifest"))
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            manifest.schema, 1,
            "unsupported tiny-crypto manifest schema"
        );
        for name in manifest
            .select
            .iter()
            .chain(manifest.allow.iter().flatten())
        {
            assert!(capabilities.contains_key(name), "unknown capability {name}");
        }
        selected.extend(manifest.select);
        permitted = manifest.allow;
        limits = manifest.limits;
        tuning = manifest.tuning;
        hardware = manifest.hardware;
        piv_cite_test_oids = manifest.piv_cite_test_oids;
    }

    let selected = expand_selectors(&selected, &capabilities);
    if let Some(allow) = permitted {
        let allow = expand_selectors(&allow, &capabilities);
        let excluded: Vec<_> = selected.difference(&allow).collect();
        assert!(
            excluded.is_empty(),
            "selected capabilities outside manifest allowlist: {excluded:?}"
        );
    }
    let mut native: BTreeSet<_> = selected
        .iter()
        .flat_map(|id| capabilities[id].switches.iter().map(String::as_str))
        .collect();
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
    for id in ["piv-card-crl-targets", "piv-card-check"] {
        assert!(
            !selected.contains(id)
                || selected.contains("piv-inventory")
                || selected.contains("twic-inventory-legacy")
                || selected.contains("twic-inventory-nexgen"),
            "{id} requires a PIV or TWIC inventory selector"
        );
    }
    assert!(
        !selected.contains("x509-crl-verify-prepared")
            || !crl_prepare_hashes.is_empty()
            || !crl_source_hashes.is_empty(),
        "x509-crl-verify-prepared requires a memory or source CRL preparation hash selector"
    );
    assert!(
        !selected.contains("x509-crl-resolve")
            || (selected.contains("x509-crl-index")
                && (selected.contains("x509-path-discover")
                    || selected.contains("x509-path-discover-source"))),
        "x509-crl-resolve requires x509-crl-index and either x509-path-discover or x509-path-discover-source"
    );
    assert!(
        !selected.contains("x509-revocation-ocsp")
            || (selected.contains("x509-crl-resolve") && selected.contains("x509-ocsp-verify")),
        "x509-revocation-ocsp requires x509-crl-resolve and x509-ocsp-verify"
    );
    assert!(
        !selected.contains("x509-trust-validate") || selected.contains("x509-crl-resolve"),
        "x509-trust-validate requires x509-crl-resolve"
    );
    for capability in ["piv-sm-link", "piv-vci"] {
        assert!(
            !selected.contains(capability)
                || selected.contains("piv-sm-cs2")
                || selected.contains("piv-sm-cs7"),
            "{capability} requires piv-sm-cs2 or piv-sm-cs7"
        );
    }
    let has_piv_cvc_curve =
        selected.contains("piv-cvc-verify-p256") || selected.contains("piv-cvc-verify-p384");
    assert!(
        !selected.contains("piv-cvc-verify-intermediate") || has_piv_cvc_curve,
        "piv-cvc-verify-intermediate requires a CVC verification curve"
    );
    assert!(
        !selected.contains("piv-cvc-signer-authenticate")
            || (selected.contains("x509-trust-validate") && has_piv_cvc_curve),
        "piv-cvc-signer-authenticate requires x509-trust-validate and a CVC verification curve"
    );
    assert!(
        !selected.contains("twic-cvc-signer-authenticate")
            || selected.contains("piv-cvc-signer-authenticate"),
        "twic-cvc-signer-authenticate requires piv-cvc-signer-authenticate"
    );
    assert!(
        !selected
            .iter()
            .any(|id| id.starts_with("cms-") && id.ends_with("-shake256"))
            || selected
                .iter()
                .any(|id| id == "ed448" || id.starts_with("ml-dsa-")),
        "CMS SHAKE256 selections require ed448 or an ml-dsa parameter set"
    );
    if selected.contains("cms-validation") {
        assert!(
            ["validation-workspace", "x509-trust-validate", "x509-certificate-read"]
                .iter()
                .all(|id| selected.contains(*id))
                // Composed validation uses the digest-verifier hash selection.
                && selected.iter().filter_map(|id| id.strip_prefix("cms-signed-data-path-"))
                    .any(|hash| selected.contains(&format!("cms-verify-digest-{hash}"))),
            "cms-validation requires validation-workspace, x509-trust-validate, x509-certificate-read and matching CMS signed-data path and digest hashes"
        );
    }
    if selected.contains("piv-chuid-authenticate") {
        assert!(
            selected.contains("piv-cms-chuid")
                && selected.contains("x509-trust-validate")
                && selected.iter().any(|id| id.starts_with("cms-signed-data-path-")),
            "piv-chuid-authenticate requires piv-cms-chuid, x509-trust-validate and a CMS signed-data hash"
        );
        let piv_reader =
            selected.contains("piv-object-chuid") || selected.contains("piv-object-chuid-legacy");
        let piv_profile = selected.contains("piv-certificate-profile")
            || selected.contains("twic-certificate-profile");
        let twic_reader = selected.contains("twic-object-chuid-signed")
            || selected.contains("piv-object-chuid-legacy");
        let twic_profile =
            selected.contains("twic-certificate-profile") && selected.contains("piv-cms-twic-oids");
        assert!(
            (piv_reader && piv_profile) || (twic_reader && twic_profile),
            "piv-chuid-authenticate requires a viable signed PIV or TWIC route"
        );
    }
    if selected.contains("piv-card-check") {
        assert!(
            selected.contains("piv-card-report")
                && selected.contains("piv-card-certificate-validation")
                && selected.contains("piv-credential-validation"),
            "piv-card-check requires piv-card-report, piv-card-certificate-validation and piv-credential-validation"
        );
        // The optional SM card CVC check verifies the live link's peer.
        assert!(
            !native.contains("TC_ENABLE_PIV_CVC") || native.contains("TC_ENABLE_PIV_SM_APDU"),
            "piv-card-check with piv-cvc-read requires piv-sm-link or piv-vci"
        );
    }
    if selected.contains("piv-card-certificate-validation") {
        assert!(
            selected.contains("cms-validation")
                && (selected.contains("piv-certificate-profile")
                    || selected.contains("twic-certificate-profile")),
            "piv-card-certificate-validation requires cms-validation and a PIV or TWIC certificate profile"
        );
    }
    if selected.contains("piv-credential-validation") {
        assert!(
            selected.contains("cms-validation") && selected.contains("piv-security-authenticate"),
            "piv-credential-validation requires cms-validation and piv-security-authenticate"
        );
        if selected.contains("twic-certificate-profile") {
            native.insert("TC_ENABLE_TWIC");
        }
        // A separate TWIC transport selection can also enable the TWIC
        // identifier readers when the full PIV object family is present.
        if native.contains("TC_ENABLE_TWIC") {
            native.insert("TC_ENABLE_TWIC_UUID");
        }
    }
    let piv_security_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("piv-security-digest-"))
        .collect();
    assert!(
        piv_security_hashes.is_empty() || selected.contains("piv-security-authenticate"),
        "mapped Security Object digests require piv-security-authenticate"
    );
    if selected.contains("piv-security-authenticate") {
        assert!(
            selected.contains("piv-chuid-authenticate")
                && selected.contains("piv-object-security")
                && selected.contains("piv-cms-security"),
            "piv-security-authenticate requires piv-chuid-authenticate, piv-object-security, and piv-cms-security"
        );
    }
    let verify_biometrics = [
        (
            "piv-biometric-authenticate-fingerprint",
            "piv-object-fingerprint",
        ),
        ("piv-biometric-authenticate-face-piv", "piv-object-face"),
        ("piv-biometric-authenticate-face-twic", "twic-object-face"),
    ];
    for (operation, reader) in verify_biometrics {
        if selected.contains(operation) {
            assert!(
                ["piv-chuid-authenticate", "piv-cms-biometric", "piv-object-cbeff",
                 "piv-object-cbeff-metadata", "piv-object-cbeff-format", reader]
                    .iter().all(|id| selected.contains(*id)),
                "{operation} requires CHUID authentication, biometric CMS, CBEFF readers and {reader}"
            );
        }
    }
    assert!(
        !selected.contains("piv-biometric-embedded-signer")
            || verify_biometrics
                .iter()
                .any(|(operation, _)| selected.contains(*operation)),
        "piv-biometric-embedded-signer requires a biometric authentication operation"
    );
    if selected.contains("twic-legacy-authenticate-live") {
        assert!(
            [
                "piv-chuid-authenticate", "piv-security-authenticate", "twic-certificate-profile",
                "twic-object-chuid-signed", "piv-object-chuid-legacy", "piv-cms-twic-oids",
                "piv-object-certificate-slot-read", "piv-get-data", "twic-get-data",
                "twic-ccl-snapshot", "twic-ccl-freshness", "x509-time-unix",
            ]
            .iter()
            .all(|id| selected.contains(*id))
                && (selected.contains("cms-signed-data-path-sha1")
                    || selected.contains("cms-signed-data-path-sha256"))
                && (selected.contains("piv-security-digest-sha1")
                    || selected.contains("piv-security-digest-sha256"))
                && selected.contains("piv-key-proof-rsa2048-pkcs1v15"),
            "twic-legacy-authenticate-live requires Legacy TWIC/PIV CHUID and 9E acquisition, signed Security Object digests, CRL/CCL trust, UTC conversion and an RSA-2048 PKCS #1 v1.5 PIV proof"
        );
    }
    if selected.contains("piv-federal-authenticate-pin") {
        assert!(
            selected.contains("piv-federal-authenticate") && selected.contains("piv-pin-verify"),
            "piv-federal-authenticate-pin requires piv-federal-authenticate and piv-pin-verify"
        );
    }
    if selected.contains("piv-federal-authenticate") {
        assert!(
            ["piv-catalog", "piv-get-data", "piv-certificate-profile",
             "piv-object-certificate-slot-decode", "piv-object-chuid", "piv-chuid-authenticate",
             "piv-security-authenticate", "x509-time-unix"]
                .iter().all(|id| selected.contains(*id))
                && !piv_security_hashes.is_empty()
                && selected.iter().any(|id| id.starts_with("piv-key-proof-")
                    && !id.starts_with("piv-key-proof-rsa1024-")),
            "piv-federal-authenticate requires the PIV catalog, GET DATA, 9E decoding and proof, PIV CHUID, a Security Object digest, and UTC conversion"
        );
    }
    if selected.contains("twic-nexgen-authenticate") {
        assert!(
            ["piv-chuid-authenticate", "cms-signed-data-path-sha256", "twic-certificate-profile", "twic-object-chuid-signed",
             "piv-cms-twic-oids", "twic-ccl-snapshot", "twic-ccl-freshness", "x509-time-unix"]
                .iter().all(|id| selected.contains(*id))
                && selected.iter().any(|id| id.starts_with("twic-nexgen-key-proof-"))
                && (selected.contains("twic-select") || selected.contains("twic-get-data")),
            "twic-nexgen-authenticate requires TWIC CHUID trust, CCL snapshot and freshness, UTC conversion, a TWIC selection route and a NEXGEN proof algorithm"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live") {
        assert!(
            ["twic-nexgen-authenticate", "twic-get-data", "twic-object-certificate-read",
             "piv-security-authenticate", "piv-security-digest-sha256"]
                .iter().all(|id| selected.contains(*id)),
            "twic-nexgen-authenticate-live requires NEXGEN authentication, TWIC GET DATA and certificate read, and SHA-256 Security Object digests"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live-gzip") {
        assert!(
            selected.contains("twic-nexgen-authenticate-live")
                && selected.contains("twic-object-certificate-decode"),
            "twic-nexgen-authenticate-live-gzip requires live NEXGEN authentication and TWIC certificate decoding"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live-embedded-biometric-signer") {
        assert!(
            ["twic-nexgen-authenticate-live", "piv-biometric-embedded-signer",
             "twic-object-decrypt", "tlv-read-iso7816"]
                .iter().all(|id| selected.contains(*id))
                && (selected.contains("piv-biometric-authenticate-fingerprint")
                    || selected.contains("piv-biometric-authenticate-face-twic")),
            "live embedded NEXGEN biometric signers require biometric trust, TWIC decryption, ISO 7816 read and a NEXGEN biometric operation"
        );
    }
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
    for id in &selected {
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
    for id in &selected {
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
    for id in &selected {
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
    for id in &selected {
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
    for id in &selected {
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
    tuning::hardware(&hardware, &mut native);
    let target = env::var("TARGET").expect("Cargo did not provide TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo did not provide OUT_DIR"));
    let mut config = cmake::Config::new(".");
    config
        .define("TC_RUST_ABI_SOURCE", out.join("rust_abi_check.c"))
        .define("CMAKE_INSTALL_LIBDIR", "lib")
        .define("CMAKE_INSTALL_INCLUDEDIR", "include")
        .profile("MinSizeRel");
    let mut options = BTreeMap::from(
        [
            ("TINY_CRYPTO_TARGET", ""),
            ("TINY_CRYPTO_RESOURCE_PROFILE", ""),
            ("TINY_CRYPTO_BUILD_TESTS", "OFF"),
            ("TINY_CRYPTO_BUILD_BENCHMARKS", "OFF"),
            ("TINY_CRYPTO_BUILD_FFI", "OFF"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    for switch in switches {
        let option = switch
            .strip_prefix("TC_")
            .expect("invalid native feature name");
        options.insert(
            format!("TINY_CRYPTO_{option}"),
            if native.contains(switch) { "ON" } else { "OFF" }.to_owned(),
        );
    }
    // Pin both choices so a production rebuild clears any prior CITE setting.
    options.insert(
        "TINY_CRYPTO_PIV_CITE_TEST_OIDS".to_owned(),
        if piv_cite_test_oids { "ON" } else { "OFF" }.to_owned(),
    );
    let requested = tuning::configure(&tuning, &selected, &native, &registry, &mut options);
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
    let target_flags = embedded_flags(&target);
    // A bare-metal target has no startup code or C runtime for CMake's
    // compiler check to link, whether or not this table knows its CPU.
    let bare_metal = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none");
    if bare_metal {
        config.define("CMAKE_TRY_COMPILE_TARGET_TYPE", "STATIC_LIBRARY");
    }
    configure_c_flags(&mut config, &target, target_flags);
    let install = build_native(&mut config, &out, &registry, &options);
    let include = install.join("include");
    let native_tuning = NativeTuning::default();
    let wrapper = bindings::wrapper(rsa_widths);
    let bindings = bindings::generate(
        &wrapper,
        &include,
        &out,
        target_flags,
        bare_metal,
        native_tuning.clone(),
    );
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("cannot write tiny-crypto bindings");
    let layouts = layout::verify_native_layout(
        &out,
        &include,
        &wrapper,
        &mut config,
        &native_tuning,
        &requested,
    );
    let tuning = native_tuning.report(&requested, &registry);
    println!("cargo:rustc-check-cfg=cfg(tc_aes_runtime_sbox)");
    if matches!(
        tuning.get("aes_sbox").and_then(serde_json::Value::as_str),
        Some("runtime" | "runtime-words")
    ) {
        println!("cargo:rustc-cfg=tc_aes_runtime_sbox");
        println!("cargo:aes_runtime_sbox=1");
    }
    if tuning.get("gcm_ghash").and_then(serde_json::Value::as_str) == Some("hardware") {
        println!("cargo:aes_hardware_ghash=1");
    }
    write_build_report(
        &out,
        serde_json::json!({
            "schema": 1,
            "target": target,
            "capabilities": selected,
            "native_switches": native,
            "aes_operation_widths": aes_modes,
            "des_operation_key_bytes": des_modes,
            "iso9797_padding_masks": iso9797_masks,
            "ec_operation_curves": ec_curves,
            "rsa_keygen_bits": rsa_keygen,
            "rsa_use_bits": rsa_use,
            "rsa_padding_pairs": rsa_padding_pairs,
            "tlv_profiles": tlv_profiles,
            "der_operations": der_operations,
            "lds_operations": lds_operations,
            "lds_hash_check_algorithms": lds_hashes,
            "piv_security_digest_algorithms": piv_security_hashes,
            "piv_cite_test_oids": piv_cite_test_oids,
            "credential_formats": credential_formats,
            "piv_commands": piv_commands,
            "ccl_operations": ccl_operations,
            "x509_time_operations": x509_time_operations,
            "x509_key_types": x509_key_types,
            "x509_signature_operations": x509_signature_operations,
            "x509_native_operations": x509_native_operations,
            "x509_name_operations": x509_name_operations,
            "x509_extension_operations": x509_extension_operations,
            "native_layouts": layouts,
            "native_tuning": tuning,
            "limits": limits,
        }),
    );
    println!(
        "cargo:rustc-link-search=native={}",
        install.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=tiny-crypto-c");
    println!(
        "cargo:capabilities={}",
        selected.into_iter().collect::<Vec<_>>().join(",")
    );
    for (operation, widths) in &aes_modes {
        if !widths.is_empty() {
            println!("cargo:aes_{}=1", operation.to_ascii_lowercase());
        }
    }
    for (operation, widths) in &des_modes {
        if !widths.is_empty() {
            println!("cargo:des_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:rsa_widths={}",
        rsa_widths
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("cargo:rsa_keygen={}", u8::from(!rsa_keygen.is_empty()));
    for (operation, widths) in &rsa_use {
        if !widths.is_empty() {
            println!("cargo:rsa_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:ec_enabled={}",
        u8::from(ec_curves.values().any(|curves| !curves.is_empty()))
    );
    for (operation, curves) in &ec_curves {
        if !curves.is_empty() {
            println!("cargo:ec_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:supported={}",
        capabilities
            .iter()
            .filter(|(_, value)| value.rsa_padding.is_none())
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
}

fn write_build_report(out: &Path, mut report: serde_json::Value) {
    let fingerprint = Sha256::digest(serde_json::to_vec(&report).expect("serialize build report"));
    report["configuration_sha256"] = format!("{fingerprint:x}").into();
    fs::write(
        out.join("build-report.json"),
        serde_json::to_vec_pretty(&report).expect("serialize build report"),
    )
    .expect("cannot write build report");
}
