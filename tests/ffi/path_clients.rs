// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::host::{
    ffi::{constants, TC_FFI_LIMIT, TC_FFI_UNSUPPORTED},
    parse::{Error, ParseLimits},
    validation::{PathExceptions, Revocation, Trust, UtcTime},
    x509_path::{Capacity, Policy, Workspace},
};

fn decode(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn decode_list(text: &str) -> Vec<Vec<u8>> {
    text.split(',')
        .filter(|item| *item != "-")
        .map(decode)
        .collect()
}

fn exceptions(bits: u32) -> PathExceptions {
    let selected = [
        PathExceptions::ALLOW_PROFILE_VIOLATIONS,
        PathExceptions::ALLOW_EXPIRED_ANCHOR,
        PathExceptions::ALLOW_NON_CA_ANCHOR,
        PathExceptions::ALLOW_SHA1,
        PathExceptions::ALLOW_WEAK_KEYS,
        PathExceptions::ALLOW_NONCRITICAL_CONSTRAINTS,
    ]
    .into_iter()
    .filter(|one| bits & one.bits() != 0)
    .fold(PathExceptions::NONE, |all, one| all | one);
    assert_eq!(selected.bits(), bits);
    selected
}

/// Replay the exception and depth regression cases, written by
/// tests/x509/flat_cases.py, through path building and certificate validation.
fn check_regression_cases(job: &mut Workspace) {
    let cases = std::env::var_os("TC_X509_ANCHOR_CASES").expect("regression case file");
    let cases = std::fs::read_to_string(cases).unwrap();
    assert!(cases.lines().count() > 0);
    for line in cases.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let flags: u32 = fields[1].parse().unwrap();
        let baseline = constants::X509_PATH_BASELINE_REQUIREMENTS as u32;
        let allowed = exceptions(flags & !baseline);
        let skew: u32 = fields[2].parse().unwrap();
        let part = |from: usize, to: usize| fields[3][from..to].parse::<u16>().unwrap();
        let at = UtcTime {
            year: part(0, 4),
            month: part(4, 6) as u8,
            day: part(6, 8) as u8,
            hour: part(8, 10) as u8,
            minute: part(10, 12) as u8,
            second: part(12, 14) as u8,
        };
        let (build, validate, name) = (fields[4], fields[5], fields[12]);
        let target = decode(fields[6]);
        let (anchors, candidates) = (decode_list(fields[7]), decode_list(fields[8]));
        let crls = decode_list(fields[11]);
        let anchors: Vec<&[u8]> = anchors.iter().map(Vec::as_slice).collect();
        let candidates: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let max_depth = (fields[9] != "-").then(|| fields[9].parse().unwrap());
        // The host path workspace fixes its certificate limit.
        if build != "-" && fields[10] == "-" {
            let mut policy = Policy::new(
                at,
                ParseLimits {
                    max_input: 4096,
                    max_value: 4096,
                    max_elements: 512,
                    max_depth: 16,
                    work: 1_000_000,
                },
            );
            policy.skew_seconds = skew;
            policy.exceptions = allowed;
            policy.baseline_requirements = flags & baseline != 0;
            policy.max_depth = max_depth;
            let built = job.build(&target, &anchors, &candidates, &mut policy);
            assert_eq!(built.is_ok(), build == "valid", "{name}: {built:?}");
        }
        if validate != "-" {
            let mut trust = Trust::new(&anchors, at);
            trust.candidates = &candidates;
            trust.crls = &crls;
            trust.revocation = if crls.is_empty() {
                Revocation::WhenAvailable
            } else {
                Revocation::Required
            };
            trust.exceptions = allowed;
            trust.max_depth = max_depth;
            trust.baseline_requirements = flags & baseline != 0;
            let report = trust.validate_certificate(&target);
            assert_eq!(report.is_ok(), validate == "valid", "{name}: {report:?}");
        }
    }
}

pub fn check(base: &std::path::Path, mode: &str) {
    let workspace = Workspace::new(Capacity::default());
    if !matches!(mode, "card" | "full") {
        assert_eq!(workspace.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    let mut job = workspace.unwrap();
    // The regression certificates use ECDSA, which the card profile omits.
    if mode == "full" {
        check_regression_cases(&mut job);
    }
    let read = |name: &str| std::fs::read(base.join("twic/synthetic/nexgen").join(name)).unwrap();
    let root = read("root.der");
    let issuer = read("issuer.der");
    let card = read("card.der");
    let at = UtcTime {
        year: 2026,
        month: 9,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
    };
    let mut policy = Policy::new(
        at,
        ParseLimits {
            max_input: 4096,
            max_value: 4096,
            max_elements: 1024,
            max_depth: 16,
            work: 200000000,
        },
    );
    let report = job.build(&card, &[&root], &[&issuer], &mut policy).unwrap();
    assert!(job.size() > 0 && report.work_used > 0);
    assert_eq!(report.anchor_index, 0);
    assert_eq!(report.intermediate_indices, [0]);
    let ordered = job.validate(&card, &root, &[&issuer], &mut policy).unwrap();
    assert_eq!(report.intermediate_indices, ordered.intermediate_indices);
    let bare = job
        .validate_bare(&card, &issuer[97..133], &issuer[133..427], &[], &mut policy)
        .unwrap();
    assert_eq!(
        bare.policies,
        [vec![43, 6, 1, 4, 1, 129, 227, 82, 2, 1, 3, 17]]
    );
    let request = job.ocsp_request(
        &card,
        &issuer,
        &mut policy.limits,
        super::host::hashing::Algorithm::Sha256,
        &[],
    );
    if mode == "full" {
        assert_eq!(request.unwrap().len(), 96);
        let mut settings = super::host::x509_path::OcspPolicy {
            at: UtcTime {
                month: 1,
                day: 1,
                ..at
            },
            limits: policy.limits,
            max_responses: 1,
            max_certificates: 0,
            candidates: &[],
            nonce: &[],
            nonce_mode: super::host::x509_path::OcspNonceMode::Required,
            skew_seconds: 0,
            max_age_seconds: 0,
            exceptions: PathExceptions::NONE,
        };
        use super::host::x509_path::OcspStatus;
        for (file, status) in [
            ("card-ocsp-good.der", OcspStatus::Good),
            ("card-ocsp-revoked.der", OcspStatus::Revoked),
        ] {
            let revoked = status == OcspStatus::Revoked;
            let result = job
                .verify_ocsp(&read(file), &card, &issuer, &mut settings)
                .unwrap();
            assert_eq!(result.status, status);
            assert_eq!(result.revoked_at.is_some(), revoked);
            assert!(result.responder.is_none());
        }
    } else {
        assert_eq!(request.err(), Some(Error(TC_FFI_UNSUPPORTED)));
    }
    policy.limits.work = 0;
    assert_eq!(
        job.validate(&card, &root, &[&issuer], &mut policy),
        Err(Error(TC_FFI_LIMIT))
    );
}
