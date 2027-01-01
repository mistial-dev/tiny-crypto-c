// SPDX-License-Identifier: GPL-2.0-or-later
//! Compile-time comparison of the generated layouts with the C compiler.

use crate::tuning::{NativeTuning, Requested};
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

pub type Layouts = BTreeMap<String, BTreeMap<String, usize>>;

pub fn verify_native_layout(
    out: &Path,
    include: &Path,
    wrapper: &str,
    config: &mut cmake::Config,
    tuning: &NativeTuning,
    requested: &Requested,
) -> Layouts {
    let bindings =
        fs::read_to_string(out.join("bindings.rs")).expect("cannot read generated layouts");
    let tags = tagged_types(&[include, Path::new("src")]);
    let mut source = wrapper.to_owned();
    source.push_str("typedef char tc_rust_status_size[(sizeof(TC_status) == 4) ? 1 : -1];\n");
    tuning.verify(requested, &mut source);
    let mut checks = 0;
    let mut layouts = Layouts::new();
    for assertion in bindings.split(';') {
        let Some((label, rest)) = assertion.split_once("[\"") else {
            continue;
        };
        let Some((name, rust_assertion)) = rest.split_once("\"]") else {
            continue;
        };
        let (kind, member) = if let Some(name) = name.strip_prefix("Size of ") {
            ("size", name)
        } else if let Some(name) = name.strip_prefix("Alignment of ") {
            ("align", name)
        } else if let Some(name) = name.strip_prefix("Offset of field: ") {
            ("offset", name)
        } else {
            assert!(!label.trim_end().ends_with("const _: () = {"));
            continue;
        };
        let (ty, field) = member.split_once("::").unwrap_or((member, ""));
        // A nested anonymous type has no C name. The offsets and size of the
        // containing type cover it.
        if ty.contains("__bindgen_ty_") {
            continue;
        }
        let c_ty = match tags.get(ty) {
            Some(keyword) => format!("{keyword} {ty}"),
            None => ty.to_owned(),
        };
        let (_, expected) = rust_assertion
            .rsplit_once(" - ")
            .expect("missing bindgen layout value");
        let (expected, _) = expected
            .split_once("usize")
            .expect("unrecognized bindgen layout value");
        let expected: usize = expected.parse().expect("non-integer bindgen layout value");
        let property = if field.is_empty() {
            kind.to_owned()
        } else {
            format!("offset.{field}")
        };
        layouts
            .entry(ty.to_owned())
            .or_default()
            .insert(property, expected);
        // Bindgen appends an underscore to C fields named with Rust keywords.
        let c_field = match (ty, field) {
            ("TC_KEY_rsa_private_key" | "TC_X509_public_key" | "TC_X509_general_name", "type_") => {
                "type"
            }
            _ => field,
        };
        let c_expression = match kind {
            "size" => format!("sizeof({c_ty})"),
            "align" => format!("offsetof(struct {{ char pad; {c_ty} value; }}, value)"),
            _ => format!("offsetof({c_ty}, {c_field})"),
        };
        writeln!(
            source,
            "typedef char tc_rust_{kind}_{ty}_{field}[({c_expression} == {expected}) ? 1 : -1];"
        )
        .unwrap();
        checks += 1;
    }
    assert!(checks >= 8, "bindgen emitted too few layouts to verify");
    let probe = out.join("rust_abi_check.c");
    fs::write(&probe, source).expect("cannot write C layout checks");
    // Build with the same generator, compiler and flags as the installed archive.
    config
        .always_configure(false)
        .build_target("tc_rust_abi_check")
        .build();
    layouts
}

/// Struct and union tags declared by the headers. Other types are typedefs.
fn tagged_types(directories: &[&Path]) -> BTreeMap<String, &'static str> {
    let mut tags = BTreeMap::new();
    let mut pending: Vec<PathBuf> = directories.iter().map(|path| path.into()).collect();
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            let entries = fs::read_dir(&path).expect("cannot list headers");
            pending.extend(entries.map(|entry| entry.expect("cannot list headers").path()));
        } else if path.extension().is_some_and(|extension| extension == "h") {
            let text = fs::read_to_string(&path).expect("cannot read header");
            let text = text.replace('{', " { ");
            let mut previous = ["", ""];
            for token in text.split_whitespace() {
                if token == "{" {
                    let keyword = match previous[0] {
                        "struct" => Some("struct"),
                        "union" => Some("union"),
                        _ => None,
                    };
                    if let Some(keyword) = keyword {
                        tags.insert(previous[1].to_owned(), keyword);
                    }
                }
                previous = [previous[1], token];
            }
        }
    }
    tags
}
