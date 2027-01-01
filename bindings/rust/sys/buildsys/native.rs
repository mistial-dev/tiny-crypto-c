// SPDX-License-Identifier: GPL-2.0-or-later
//! CMake configuration, C flags and target settings.

use crate::registry::Registry;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};

pub fn build_native(
    config: &mut cmake::Config,
    out: &Path,
    registry: &Registry,
    options: &BTreeMap<String, String>,
) -> PathBuf {
    use std::fmt::Write;

    const LEDGER_HEADER: &str = "rust-managed-options-v1\n";
    const CONDITIONAL_OPTIONS: [&str; 2] = [
        "TINY_CRYPTO_AES_DYNAMIC_WIDTHS",
        "TINY_CRYPTO_RSA_GENERATE_BITS",
    ];

    let recorded = out.join("cmake-feature-options.txt");
    let previous = fs::read_to_string(&recorded).unwrap_or_default();
    let mut stale: BTreeSet<_> = registry
        .retired_options
        .keys()
        .map(String::as_str)
        .chain(CONDITIONAL_OPTIONS)
        .collect();
    if let Some(previously_owned) = previous.strip_prefix(LEDGER_HEADER) {
        stale.extend(previously_owned.lines());
    } else {
        // Older builds recorded the entire native registry. Keep registered
        // options that the caller could have set directly in the CMake cache.
        let registered: BTreeSet<_> = registry
            .features
            .iter()
            .map(|option| {
                let suffix = option
                    .name
                    .strip_prefix("TC_")
                    .expect("invalid native option");
                format!("TINY_CRYPTO_{suffix}")
            })
            .collect();
        stale.extend(previous.lines().filter(|name| !registered.contains(*name)));
    }

    // Keep project selectors off the process command line. Reapply them
    // when Cargo reuses a configured CMake build directory.
    let mut content = String::new();
    for name in stale {
        if native_cache_option(name) && !options.contains_key(name) {
            writeln!(content, "unset({name} CACHE)").unwrap();
        }
    }
    for (name, value) in options {
        assert!(native_cache_option(name), "invalid CMake option");
        assert!(!value.contains("]]"), "invalid CMake option value");
        writeln!(
            content,
            r#"set({name} [[{value}]] CACHE STRING "Rust native selector" FORCE)"#
        )
        .unwrap();
    }
    let preload = out.join("rust-native-selectors.cmake");
    if fs::read_to_string(&preload).ok().as_deref() != Some(content.as_str()) {
        fs::write(&preload, content).expect("could not write CMake selector preload");
    }
    config.configure_arg("-C").configure_arg(&preload);
    let install = config.build();
    let mut current = LEDGER_HEADER.to_owned();
    for name in options.keys() {
        writeln!(current, "{name}").unwrap();
    }
    if current != previous {
        fs::write(recorded, current).expect("could not record CMake feature options");
    }
    install
}

fn native_cache_option(name: &str) -> bool {
    name.starts_with("TINY_CRYPTO_")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Set the whole C flag variable. The `cmake` crate would otherwise ask `cc`
/// for flags with warnings off, and `-w` also silences `-Werror=shadow`.
pub fn configure_c_flags(config: &mut cmake::Config, target: &str, target_flags: &[&str]) {
    let host = env::var("HOST").expect("Cargo did not provide HOST");
    let mut build = cc::Build::new();
    build
        .cargo_metadata(false)
        .opt_level(0)
        .debug(false)
        .warnings(true)
        .extra_warnings(false)
        .host(&host)
        .target(target)
        .no_default_flags(!target_flags.is_empty());
    if !target_flags.is_empty() {
        build.flag("-ffunction-sections").flag("-fdata-sections");
        for flag in target_flags {
            build.flag(flag);
        }
    }
    let flags = build
        .get_compiler()
        .args()
        .iter()
        .map(|flag| flag.to_str().expect("C compiler flag is not UTF-8"))
        // The CMake build type owns optimization and debug information.
        .filter(|flag| !(flag.starts_with("-O") || flag.starts_with("/O") || *flag == "-g"))
        .collect::<Vec<_>>()
        .join(" ");
    config.define("CMAKE_C_FLAGS", &flags);
    if target.contains("msvc") {
        // Visual Studio generators read only the per-build-type variable.
        config.define("CMAKE_C_FLAGS_MINSIZEREL", &flags);
    }
}

pub fn embedded_flags(target: &str) -> &'static [&'static str] {
    match target {
        "thumbv6m-none-eabi" => &[
            "-mcpu=cortex-m0plus",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv7m-none-eabi" => &[
            "-mcpu=cortex-m3",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv7em-none-eabi" => &[
            "-mcpu=cortex-m4",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv7em-none-eabihf" => &[
            "-mcpu=cortex-m4",
            "-mthumb",
            "-mfpu=fpv4-sp-d16",
            "-mfloat-abi=hard",
            "-fno-short-enums",
        ],
        "thumbv8m.main-none-eabi" => &[
            "-mcpu=cortex-m33",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv8m.main-none-eabihf" => &[
            "-mcpu=cortex-m33",
            "-mthumb",
            "-mfpu=fpv5-sp-d16",
            "-mfloat-abi=hard",
            "-fno-short-enums",
        ],
        "riscv32imac-unknown-none-elf" => &["-march=rv32imac", "-mabi=ilp32", "-fno-short-enums"],
        _ => &[],
    }
}
