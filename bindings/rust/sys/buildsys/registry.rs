// SPDX-License-Identifier: GPL-2.0-or-later
//! Manifest, capability registry and native feature registry.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    #[serde(default)]
    pub select: BTreeSet<String>,
    pub allow: Option<BTreeSet<String>>,
    pub limits: Option<Limits>,
    #[serde(default)]
    pub tuning: BTreeMap<String, String>,
    #[serde(default)]
    pub hardware: BTreeMap<String, bool>,
    #[serde(default)]
    pub piv_cite_test_oids: bool,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub flash_bytes: Option<u64>,
    pub static_ram_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub capabilities: BTreeMap<String, Capability>,
    pub rsa_padding: RsaPadding,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    // An omitted value also exposes this selector in Cargo.
    pub cargo: Option<bool>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub switches: Vec<String>,
    #[serde(default)]
    pub includes: Vec<String>,
    pub aes_mode: Option<ModeSelector>,
    pub des_mode: Option<ModeSelector>,
    pub ec: Option<EcSelector>,
    pub rsa_keygen: Option<u16>,
    pub rsa_use: Option<ModeSelector>,
    #[serde(skip)]
    pub rsa_padding: Option<RsaPaddingPair>,
    pub iso9797: Option<Iso9797Selector>,
    pub piv_command: Option<String>,
    /// The footgun feature this capability needs beside it.
    pub footgun: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsaPadding {
    pub oaep_excluded: Vec<[u16; 2]>,
    pub widths: Vec<u16>,
    pub verify_only_widths: Vec<u16>,
    pub hashes: Vec<u16>,
    pub operations: Vec<RsaPaddingOperation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsaPaddingOperation {
    pub selector: String,
    pub native: String,
    pub cargo: BTreeSet<String>,
}

pub struct RsaPaddingPair {
    pub option: String,
    pub pair: String,
}

impl RsaPadding {
    pub fn insert_selectors(&self, capabilities: &mut BTreeMap<String, Capability>) {
        for operation in &self.operations {
            let mut exposed = operation.cargo.clone();
            let verify_only: &[u16] = if operation.selector.starts_with("pss-verify") {
                &self.verify_only_widths
            } else {
                &[]
            };
            for width in self.widths.iter().chain(verify_only) {
                for hash in &self.hashes {
                    if operation.selector.starts_with("oaep-")
                        && self.oaep_excluded.contains(&[*width, *hash])
                    {
                        continue;
                    }
                    for mgf in &self.hashes {
                        let pair = format!("sha{hash}-mgf1-sha{mgf}");
                        let selector = format!("rsa{width}-{}-{pair}", operation.selector);
                        let capability = Capability {
                            cargo: Some(exposed.remove(&selector)),
                            switches: {
                                let mut switches = vec![
                                    "TC_ENABLE_RSA".to_owned(),
                                    format!("TC_ENABLE_SHA{hash}"),
                                    format!("TC_ENABLE_SHA{mgf}"),
                                ];
                                if verify_only.contains(width) {
                                    // It needs an ordinary width beside it.
                                    switches.push(format!("TC_RSA_ENABLE_VERIFY_{width}"));
                                    switches.push("TC_RSA_ENABLE_2048".to_owned());
                                } else {
                                    switches.push(format!("TC_RSA_ENABLE_{width}"));
                                }
                                switches
                            },
                            rsa_padding: Some(RsaPaddingPair {
                                option: format!("{}_{width}_PAIRS", operation.native),
                                pair,
                            }),
                            ..Capability::default()
                        };
                        assert!(
                            capabilities.insert(selector.clone(), capability).is_none(),
                            "duplicate selector {selector}"
                        );
                    }
                }
            }
            assert!(exposed.is_empty(), "unknown Cargo selectors {exposed:?}");
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeSelector {
    pub width: u16,
    pub operation: String,
}

pub const AES_MODES: &[&str] = &[
    "BLOCK_ENCRYPT",
    "BLOCK_DECRYPT",
    "DYNAMIC_BLOCK_ENCRYPT",
    "DYNAMIC_BLOCK_DECRYPT",
    "DYNAMIC_CBC_ENCRYPT",
    "DYNAMIC_CBC_DECRYPT",
    "DYNAMIC_CMAC",
    "DYNAMIC_CMAC_VERIFY",
    "GCM_SEAL",
    "GCM_SEAL_ONESHOT",
    "GCM_SEAL_STREAM",
    "GCM_OPEN",
    "CCM_SEAL",
    "CCM_OPEN",
    "EAX_SEAL",
    "EAX_OPEN",
    "EAX_PRIME_SEAL",
    "EAX_PRIME_OPEN",
    "SIV_SEAL",
    "SIV_OPEN",
    "CMAC_GENERATE",
    "CMAC_GENERATE_ONESHOT",
    "CMAC_GENERATE_STREAM",
    "CMAC_VERIFY",
    "CMAC_KDF_COUNTER",
    "CMAC_KDF_FEEDBACK",
    "CMAC_KDF_PIPELINE",
    "CBC_ENCRYPT",
    "CBC_DECRYPT",
    "CTR",
    "OFB",
    "KW_WRAP",
    "KW_UNWRAP",
    "KWP_WRAP",
    "KWP_UNWRAP",
    "DRBG_CTR_DF",
    "DRBG_CTR_NO_DF",
];

pub const DES_MODES: [&str; 14] = [
    "BLOCK_ENCRYPT",
    "BLOCK_DECRYPT",
    "CBC_ENCRYPT",
    "CBC_DECRYPT",
    "CBC_ENCRYPT_INVERSE",
    "CBC_DECRYPT_INVERSE",
    "CTR",
    "OFB",
    "CFB1_ENCRYPT",
    "CFB1_DECRYPT",
    "CFB8_ENCRYPT",
    "CFB8_DECRYPT",
    "CFB64_ENCRYPT",
    "CFB64_DECRYPT",
];

pub const ISO9797_VARIANTS: [&str; 4] = ["ALG1_TDEA2", "ALG1_TDEA3", "ALG3_TDEA2", "ALG3_TDEA3"];
pub const ISO9797_DIRECTIONS: [&str; 3] = ["GENERATE_ONESHOT", "GENERATE_STREAM", "VERIFY"];
pub const ISO9797_PADDING_PRESETS: [&str; 8] = [
    "off",
    "aligned",
    "method1",
    "aligned-method1",
    "method2",
    "aligned-method2",
    "method1-method2",
    "all",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Iso9797Selector {
    pub variant: String,
    pub direction: String,
    pub padding: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcSelector {
    pub curve: u16,
    pub operation: String,
    pub hash: Option<u16>,
}

pub const EC_CURVE_MASKS: [&str; 13] = [
    "PUBLIC",
    "VALIDATE",
    "ECDH",
    "POINT",
    "VERIFY",
    "SIGN_RANDOM",
    "SIGN_RFC6979",
    "GENERATE",
    "RFC6979_SHA1",
    "RFC6979_SHA224",
    "RFC6979_SHA256",
    "RFC6979_SHA384",
    "RFC6979_SHA512",
];

#[derive(Deserialize)]
pub struct Registry {
    pub features: Vec<NativeOption>,
    #[serde(default)]
    pub retired_options: BTreeMap<String, String>,
}

impl Registry {
    /// Named numeric values the registry accepts for one native option.
    pub fn named_values(&self, option: &str) -> Vec<(&str, i64)> {
        self.features
            .iter()
            .find(|entry| entry.name == option)
            .and_then(|entry| entry.values.as_ref())
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| panic!("{option} has no named values"))
            .iter()
            .filter_map(|entry| Some((entry["name"].as_str()?, entry["value"].as_i64()?)))
            .collect()
    }
}

#[derive(Deserialize)]
pub struct NativeOption {
    #[serde(rename = "macro")]
    pub name: String,
    pub values: Option<serde_json::Value>,
    pub value_set: Option<String>,
}

pub const FOOTGUN_PREFIX: &str = "footgun-";

/// Panics when a selected capability lacks the footgun feature it needs.
pub fn require_footguns(selected: &BTreeSet<String>, capabilities: &BTreeMap<String, Capability>) {
    for name in selected {
        if let Some(footgun) = &capabilities[name].footgun {
            assert!(
                selected.contains(footgun),
                "capability {name} is a footgun algorithm: also enable the {footgun} feature"
            );
        }
    }
}

pub fn expand_selectors(
    selectors: &BTreeSet<String>,
    capabilities: &BTreeMap<String, Capability>,
) -> BTreeSet<String> {
    let mut effective = BTreeSet::new();
    for selector in selectors {
        let capability = &capabilities[selector];
        if capability.all {
            // A footgun and the capabilities that need it join "full" only
            // when the build names the footgun.
            effective.extend(
                capabilities
                    .iter()
                    .filter(|(name, entry)| {
                        !entry.all
                            && entry.includes.is_empty()
                            && !name.starts_with(FOOTGUN_PREFIX)
                            && entry
                                .footgun
                                .as_ref()
                                .is_none_or(|footgun| selectors.contains(footgun))
                    })
                    .map(|(name, _)| name.clone()),
            );
        } else if capability.includes.is_empty() {
            effective.insert(selector.clone());
        } else {
            effective.extend(capability.includes.iter().cloned());
        }
    }
    effective
}
