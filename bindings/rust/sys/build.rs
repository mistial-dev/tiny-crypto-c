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
#[path = "buildsys/options.rs"]
mod options;
#[path = "buildsys/registry.rs"]
mod registry;
#[path = "buildsys/rules.rs"]
mod rules;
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
        "bindings/rust/sys/rules.toml",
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
                    && capability.rsa_padding.is_none()
                    && capability.footgun.is_none(),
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
        if let Some(footgun) = &capability.footgun {
            assert!(
                footgun.starts_with(FOOTGUN_PREFIX) && capabilities.contains_key(footgun),
                "selector {name} names an unknown footgun {footgun}"
            );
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
    require_footguns(&selected, &capabilities);
    assert!(
        !piv_cite_test_oids || selected.contains("footgun-cite-test-oids"),
        "piv_cite_test_oids is a footgun: also enable the footgun-cite-test-oids feature"
    );
    let mut native: BTreeSet<_> = selected
        .iter()
        .flat_map(|id| capabilities[id].switches.iter().map(String::as_str))
        .collect();
    if selected.contains("piv-credential-validation") {
        if selected.contains("twic-certificate-profile") {
            native.insert("TC_ENABLE_TWIC");
        }
        // A separate TWIC transport selection can also enable the TWIC
        // identifier readers when the full PIV object family is present.
        if native.contains("TC_ENABLE_TWIC") {
            native.insert("TC_ENABLE_TWIC_UUID");
        }
    }
    rules::check(&selected, &native, &capabilities);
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
    // Weak DES keys are rejected unless their footgun asks otherwise.
    if !native.contains("TC_FOOTGUN_DES_WEAK_KEYS") {
        options.insert(
            "TINY_CRYPTO_DES_REJECT_WEAK_KEYS".to_owned(),
            "ON".to_owned(),
        );
    }
    // Pin both choices so a production rebuild clears any prior CITE setting.
    options.insert(
        "TINY_CRYPTO_PIV_CITE_TEST_OIDS".to_owned(),
        if piv_cite_test_oids { "ON" } else { "OFF" }.to_owned(),
    );
    let requested = tuning::configure(&tuning, &selected, &native, &registry, &mut options);
    let resolved = options::assemble(
        options::Input {
            selected: &selected,
            native: &native,
            capabilities: &capabilities,
            rsa_widths,
            verify_only_widths: &verify_only_widths,
        },
        &mut options,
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
    fs::write(
        out.join("bindings.rs"),
        bindings::hide_private_items(&bindings.to_string()),
    )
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
    let mut report = serde_json::json!({
            "schema": 1,
            "target": target,
            "capabilities": selected,
            "native_switches": native,
        "piv_cite_test_oids": piv_cite_test_oids,
            "native_layouts": layouts,
            "native_tuning": tuning,
            "limits": limits,
    });
    for (name, value) in resolved.report {
        report[name] = value;
    }
    write_build_report(&out, report);
    println!(
        "cargo:rustc-link-search=native={}",
        install.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=tiny-crypto-c");
    // Dependent build scripts read this as DEP_TINY_CRYPTO_C_INCLUDE.
    println!("cargo:include={}", include.display());
    println!(
        "cargo:capabilities={}",
        selected.into_iter().collect::<Vec<_>>().join(",")
    );
    for line in resolved.metadata {
        println!("cargo:{line}");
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
