// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Link the installed host library. Set `TINY_CRYPTO_LIB_DIR` to its directory
//! when it is outside the linker's default search path.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=TINY_CRYPTO_LIB_DIR");
    if let Some(directory) = std::env::var_os("TINY_CRYPTO_LIB_DIR") {
        println!(
            "cargo:rustc-link-search=native={}",
            std::path::Path::new(&directory).display()
        );
    }
    println!("cargo:rustc-link-lib=dylib=tiny-crypto-c-ffi");
}
