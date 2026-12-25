// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! The anchor certificate regression cases (issues 99 to 101, 103, 111 and 118) through the
//! safe anchor conversion and path search.
#![cfg(all(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-trust-anchor-from-certificate",
    tc_capability = "x509-signature-native-message"
))]
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        path::{
            discover, AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathExceptions,
            PathOptions, PathStorage, PathWorkspace, SearchWorkspace,
        },
        trust_anchor::from_certificate_der,
        CertificateWorkspace, NativeVerifier, UtcTime,
    },
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 4096,
    max_value: 4096,
    max_elements: 512,
    max_depth: 16,
};

fn base64(text: &str) -> Vec<u8> {
    let mut output = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for symbol in text.bytes().filter(|&symbol| symbol != b'=') {
        let value = match symbol {
            b'A'..=b'Z' => symbol - b'A',
            b'a'..=b'z' => symbol - b'a' + 26,
            b'0'..=b'9' => symbol - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64"),
        };
        buffer = buffer << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    output
}

fn list(case: &serde_json::Value, key: &str) -> Vec<Vec<u8>> {
    case[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| base64(value.as_str().unwrap()))
        .collect()
}

fn instant(text: &str) -> UtcTime {
    let part = |from: usize, to: usize| text[from..to].parse::<u16>().unwrap();
    UtcTime::new(
        part(0, 4),
        part(5, 7) as u8,
        part(8, 10) as u8,
        part(11, 13) as u8,
        part(14, 16) as u8,
        part(17, 19) as u8,
    )
    .unwrap()
}

#[test]
fn anchor_certificates_keep_their_checks() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../tests/vectors/x509/regression/cases.json"
    );
    // Published crates omit the repository vectors.
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut count = 0;
    for case in file["cases"].as_array().unwrap() {
        if !matches!(case["issue"].as_u64(), Some(99..=101 | 103 | 111 | 118)) {
            continue;
        }
        let name = case["name"].as_str().unwrap();
        let setting = |key: &str| {
            case["settings"][key]
                .as_str()
                .map_or(0, |value| value.parse::<u32>().unwrap())
        };
        // Path building takes no CRLs.
        if !case["crls"].as_array().unwrap().is_empty() {
            continue;
        }
        let flags = setting("TC_X509_FLAGS");
        let baseline = tiny_crypto_rust::constants::X509_PATH_BASELINE_REQUIREMENTS as u32;
        let supported = cfg!(tc_capability = "x509-baseline-requirements");
        // Path discovery leaves CRLs out. The native reader covers those cases.
        if case["issue"] == 111 && (!supported || !list(case, "crls").is_empty()) {
            continue;
        }
        let optional = |key: &str| {
            case["settings"][key]
                .as_str()
                .map(|value| value.parse::<usize>().unwrap())
        };
        let target = base64(case["target"].as_str().unwrap());
        let anchor_der = list(case, "anchors");
        let candidate_der = list(case, "candidates");
        let mut parser = CertificateWorkspace::<16, 16>::new();
        let anchors: Vec<_> = anchor_der
            .iter()
            .map(|der| AnchorRecord::new(from_certificate_der(der, LIMITS, &mut parser).unwrap()))
            .collect();
        let candidates: Vec<_> = candidate_der
            .iter()
            .map(|der| CertificateDer::new(der))
            .collect();
        let mut options = PathOptions::new(
            instant(case["at"].as_str().unwrap()),
            LIMITS,
            optional("TC_X509_MAX_CERTIFICATES").unwrap_or(4),
            4096,
            1_000_000,
        );
        options.clock_skew_seconds = setting("TC_X509_SKEW");
        options.max_depth = optional("TC_X509_MAX_DEPTH");
        options.exceptions = [
            PathExceptions::ALLOW_PROFILE_VIOLATIONS,
            PathExceptions::ALLOW_EXPIRED_ANCHOR,
            PathExceptions::ALLOW_NON_CA_ANCHOR,
            PathExceptions::ALLOW_SHA1,
            PathExceptions::ALLOW_WEAK_KEYS,
            PathExceptions::ALLOW_NONCRITICAL_CONSTRAINTS,
        ]
        .into_iter()
        .filter(|exception| flags & exception.bits() != 0)
        .fold(PathExceptions::NONE, |all, exception| all | exception);
        options.baseline_requirements = flags & baseline != 0;
        assert_eq!(options.exceptions.bits(), flags & !baseline, "{name}");
        let capacity = PathCapacity {
            frames: 16,
            extension_oids: 16,
            name_scalars: 64,
            name_attributes: 8,
            policy_nodes: 16,
            policy_edges: 16,
            policy_expected: 16,
            policy_mappings: 16,
            policies: 16,
            certificates: 4,
        };
        let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
            .map(|_| PathStorage::new())
            .collect();
        let mut workspace = PathWorkspace::new(capacity, &mut arena).unwrap();
        let mut search = SearchWorkspace::<4>::new();
        let mut provider = NativeVerifier::default();
        let found = discover(
            &target,
            CandidateSource {
                candidates: &candidates,
                anchors: &anchors,
            },
            &options,
            &mut workspace,
            &mut search,
            |message, key, work| provider.verify_message(message, key, work),
        )
        .map(|_| ());
        let expected = match case["path"].as_str().unwrap() {
            "valid" => Ok(()),
            "limit" => Err(Error::Limit),
            _ => Err(Error::Invalid),
        };
        assert_eq!(found, expected, "{name}");
        count += 1;
    }
    assert!(count > 0);
}
