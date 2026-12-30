// SPDX-License-Identifier: GPL-2.0-or-later
//! Manifest `[tuning]` and `[hardware]` settings.
//!
//! The tables below name each manifest key, the native option it sets and what
//! the selection must contain. Accepted values come from `cmake/features.json`.

use crate::registry::Registry;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    rc::Rc,
};

/// A requirement is met when any one of these native switches is enabled.
struct Need {
    any: &'static [&'static str],
    what: &'static str,
}

const AES: Need = Need {
    any: &["TC_ENABLE_AES"],
    what: "AES",
};
// SCP01 and SCP02 compile the TDEA core without the public DES family.
const DES: Need = Need {
    any: &["TC_ENABLE_DES", "TC_SCP_ENABLE_01", "TC_SCP_ENABLE_02"],
    what: "DES",
};
const GCM: Need = Need {
    any: &["TC_AES_ENABLE_GCM"],
    what: "AES-GCM",
};
const EC: Need = Need {
    any: &["TC_ENABLE_EC"],
    what: "elliptic curves",
};
const RSA: Need = Need {
    any: &["TC_ENABLE_RSA"],
    what: "RSA",
};

struct Setting {
    key: &'static str,
    option: &'static str,
    need: &'static Need,
}

/// Settings whose values the native registry lists by name.
const SETTINGS: &[Setting] = &[
    Setting {
        key: "aes_sbox",
        option: "TC_AES_SBOX_MODE",
        need: &AES,
    },
    Setting {
        key: "des_sbox",
        option: "TC_DES_SBOX_MODE",
        need: &DES,
    },
    Setting {
        key: "des_context_max_keys",
        option: "TC_DES_CONTEXT_MAX_KEYS",
        need: &DES,
    },
    Setting {
        key: "gcm_ghash",
        option: "TC_AES_GCM_GHASH_MODE",
        need: &GCM,
    },
    Setting {
        key: "ec_verify",
        option: "TC_EC_VERIFY_MODE",
        need: &EC,
    },
    Setting {
        key: "rsa_limbs",
        option: "TC_RSA_WORD_MODE",
        need: &RSA,
    },
    Setting {
        key: "rsa_power",
        option: "TC_RSA_POWER_MODE",
        need: &RSA,
    },
    Setting {
        key: "montgomery",
        option: "TC_MP_MONTGOMERY_MODE",
        need: &Need {
            any: &["TC_ENABLE_RSA", "TC_ENABLE_EC"],
            what: "RSA or elliptic curves",
        },
    },
    Setting {
        key: "keccak",
        option: "TC_KMAC_KECCAK_MODE",
        need: &Need {
            any: &["TC_ENABLE_KMAC256"],
            what: "KMAC256",
        },
    },
];

/// `[hardware]` keys. Each enables one platform hook from `crypto_hal.h`, and
/// every listed switch must already be selected.
const HOOKS: &[(&str, &str, &[&str])] = &[
    ("aes_block", "TC_AES_HARDWARE_BLOCK", &["TC_ENABLE_AES"]),
    (
        "aes_decrypt_block",
        "TC_AES_HARDWARE_DECRYPT_BLOCK",
        &["TC_ENABLE_AES"],
    ),
    (
        "aes_cbc_encrypt",
        "TC_AES_HARDWARE_CBC_ENCRYPT",
        &["TC_ENABLE_AES"],
    ),
    ("aes_cbc_mac", "TC_AES_HARDWARE_CBC_MAC", &["TC_ENABLE_AES"]),
    ("aes_ccm", "TC_AES_HARDWARE_CCM", &["TC_AES_ENABLE_CCM"]),
    ("sha256", "TC_SHA256_HARDWARE_DIGEST", &["TC_ENABLE_SHA256"]),
    ("sha512", "TC_SHA512_HARDWARE_DIGEST", &["TC_ENABLE_SHA512"]),
    (
        "hmac_sha256",
        "TC_HMAC_SHA256_HARDWARE_DIGEST",
        &["TC_ENABLE_HMAC", "TC_ENABLE_SHA256"],
    ),
    (
        "hmac_sha512",
        "TC_HMAC_SHA512_HARDWARE_DIGEST",
        &["TC_ENABLE_HMAC", "TC_ENABLE_SHA512"],
    ),
    ("ecdh", "TC_EC_HARDWARE_ECDH", &["TC_ENABLE_EC"]),
    (
        "ecdsa_verify",
        "TC_EC_HARDWARE_ECDSA_VERIFY",
        &["TC_ENABLE_EC"],
    ),
];

// The registry has no value names for the resource profile.
const PROFILES: [&str; 3] = ["micro", "mini", "desktop"];

/// Enable the requested hooks. Call this before the switch options are built.
pub fn hardware(requested: &BTreeMap<String, bool>, native: &mut BTreeSet<&str>) {
    for (key, &enabled) in requested {
        let (_, switch, needs) = HOOKS
            .iter()
            .find(|(name, ..)| name == key)
            .unwrap_or_else(|| panic!("unknown hardware hook `{key}`"));
        if !enabled {
            continue;
        }
        for need in *needs {
            assert!(
                native.contains(need),
                "hardware.{key} requires {need} in the selection"
            );
        }
        native.insert(switch);
    }
}

/// Native values requested by `[tuning]`, kept to check the compiled headers.
#[derive(Default)]
pub struct Requested {
    checks: Vec<(String, &'static str, i64)>,
    pub report: BTreeMap<String, serde_json::Value>,
}

/// Translate `[tuning]` into CMake options.
pub fn configure(
    tuning: &BTreeMap<String, String>,
    selected: &BTreeSet<String>,
    native: &BTreeSet<&str>,
    registry: &Registry,
    options: &mut BTreeMap<String, String>,
) -> Requested {
    let mut requested = Requested::default();
    let require = |key: &str, need: &Need| {
        assert!(
            need.any.iter().any(|switch| native.contains(switch)),
            "tuning.{key} requires {}",
            need.what
        );
    };
    for (key, value) in tuning {
        let unknown = |names: &[&str]| -> ! {
            panic!(
                "unknown variant `{value}` for tuning.{key}, expected one of {}",
                names.join(", ")
            )
        };
        let mut set = |option: &str, value: &str| {
            options.insert(format!("TINY_CRYPTO_{option}"), value.to_owned());
        };
        if key == "resource_profile" {
            let index = PROFILES
                .iter()
                .position(|name| name == value)
                .unwrap_or_else(|| unknown(&PROFILES));
            set("RESOURCE_PROFILE", value);
            requested
                .checks
                .push((key.clone(), "TC_RESOURCE_PROFILE", index as i64 + 1));
        } else if key == "ec_limbs" {
            require(key, &EC);
            let (mode, small) = match value.as_str() {
                "auto" => ("auto", "OFF"),
                "byte" => ("auto", "ON"),
                "wide" => ("wide", "OFF"),
                _ => unknown(&["auto", "byte", "wide"]),
            };
            set("EC_WORD_MODE", mode);
            set("EC_SMALL", small);
        } else {
            let setting = SETTINGS
                .iter()
                .find(|setting| setting.key == key)
                .unwrap_or_else(|| panic!("unknown tuning setting `{key}`"));
            require(key, setting.need);
            let values = registry.named_values(setting.option);
            let number = values
                .iter()
                .find(|(name, _)| name == value)
                .map(|&(_, number)| number)
                .unwrap_or_else(|| {
                    unknown(&values.iter().map(|&(name, _)| name).collect::<Vec<_>>())
                });
            if key == "des_context_max_keys" {
                check_des_keys(number, selected);
            }
            set(&setting.option["TC_".len()..], value);
            // `auto` GHASH resolves to a backend that the effective report names.
            if key != "gcm_ghash" {
                requested.checks.push((key.clone(), setting.option, number));
            }
        }
        requested.report.insert(key.clone(), value.clone().into());
    }
    requested
}

// A smaller context would reject the longer key at run time.
fn check_des_keys(count: i64, selected: &BTreeSet<String>) {
    let needed = if selected.iter().any(|id| id.contains("tdea3")) {
        3
    } else if selected
        .iter()
        .any(|id| id.contains("tdea2") || id.starts_with("scp01") || id.starts_with("scp02"))
    {
        2
    } else {
        1
    };
    assert!(
        count >= needed,
        "tuning.des_context_max_keys is smaller than a selected TDEA key"
    );
}

// The binding preprocessor reads the installed header. Check these values
// with the native compiler alongside the other ABI assertions.
#[derive(Clone, Debug, Default)]
pub struct NativeTuning(Rc<RefCell<BTreeMap<&'static str, i64>>>);

/// Report name, expression the native compiler must agree with, and option.
const EFFECTIVE: [(&str, &str, &str); 5] = [
    ("aes_sbox", "TC_AES_SBOX_MODE", "TC_AES_SBOX_MODE"),
    ("des_sbox", "TC_DES_SBOX_MODE", "TC_DES_SBOX_MODE"),
    (
        "des_context_max_keys",
        "TC_DES_CONTEXT_MAX_KEYS",
        "TC_DES_CONTEXT_MAX_KEYS",
    ),
    (
        "gcm_ghash",
        "TC_AES_GCM_GHASH_EFFECTIVE_MODE",
        "TC_AES_GCM_GHASH_MODE",
    ),
    ("ec_limb_bits", "TC_EC_WORD_BITS", ""),
];

impl bindgen::callbacks::ParseCallbacks for NativeTuning {
    fn process_comment(&self, comment: &str) -> Option<String> {
        // C array subscripts otherwise become links in Rust documentation.
        Some(
            comment
                .replace('[', "\\[")
                .replace(']', "\\]")
                .replace('<', "\\<"),
        )
    }

    fn item_name(&self, item: bindgen::callbacks::ItemInfo<'_>) -> Option<String> {
        item.name
            .strip_prefix("TC_RUST_CONST_")
            .map(|name| format!("TC_{name}"))
    }

    fn int_macro(&self, name: &str, value: i64) -> Option<bindgen::callbacks::IntKind> {
        let field = match name {
            "TC_RUST_TUNING_SBOX" => "aes_sbox",
            "TC_RUST_TUNING_DES_SBOX" => "des_sbox",
            "TC_RUST_TUNING_DES_KEYS" => "des_context_max_keys",
            "TC_RUST_TUNING_GHASH" => "gcm_ghash",
            "TC_RUST_TUNING_EC_BITS" => "ec_limb_bits",
            _ => return None,
        };
        self.0.borrow_mut().insert(field, value);
        None
    }
}

impl NativeTuning {
    pub fn verify(&self, requested: &Requested, source: &mut String) {
        for (field, expression, _) in EFFECTIVE {
            if let Some(value) = self.0.borrow().get(field) {
                writeln!(
                    source,
                    "typedef char tc_rust_tuning_{field}[({expression} == {value}) ? 1 : -1];"
                )
                .unwrap();
            }
        }
        for (key, expression, value) in &requested.checks {
            writeln!(
                source,
                "typedef char tc_rust_requested_{key}[({expression} == {value}) ? 1 : -1];"
            )
            .unwrap();
        }
    }

    /// Effective values, followed by the other requested settings.
    pub fn report(
        &self,
        requested: &Requested,
        registry: &Registry,
    ) -> BTreeMap<String, serde_json::Value> {
        let mut report: BTreeMap<String, serde_json::Value> = requested
            .report
            .iter()
            .filter(|(key, _)| EFFECTIVE.iter().all(|(field, ..)| field != key))
            .filter(|(key, _)| *key != "ec_limbs")
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        for (&field, &value) in self.0.borrow().iter() {
            let (.., option) = EFFECTIVE
                .iter()
                .find(|(name, ..)| *name == field)
                .expect("unknown tuning field");
            let value = if option.is_empty() {
                value.into()
            } else {
                registry
                    .named_values(option)
                    .iter()
                    .find(|&&(_, number)| number == value)
                    .unwrap_or_else(|| panic!("unrecognized {option}: {value}"))
                    .0
                    .into()
            };
            report.insert(field.to_owned(), value);
        }
        report
    }
}
