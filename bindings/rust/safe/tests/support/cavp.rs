// SPDX-License-Identifier: GPL-2.0-or-later
#![allow(
    dead_code,
    reason = "each integration test uses a subset of the corpus reader"
)]

use std::{collections::BTreeMap, fs, path::PathBuf};

pub fn corpus(relative: &str) -> String {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = PathBuf::from(root).join(relative);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub struct Record<'a> {
    pub group: &'a str,
    pub label: &'a str,
    pub line: usize,
    pub failed: bool,
    parameters: BTreeMap<&'a str, &'a str>,
    fields: Vec<(&'a str, &'a str)>,
}

impl<'a> Record<'a> {
    fn new(line: usize) -> Self {
        Self {
            group: "",
            label: "",
            line,
            failed: false,
            parameters: BTreeMap::new(),
            fields: Vec::new(),
        }
    }

    pub fn field(&self, key: &str) -> &'a str {
        self.optional_field(key)
            .unwrap_or_else(|| panic!("line {} has no {key} field", self.line))
    }

    pub fn parameter(&self, key: &str) -> &'a str {
        self.parameters
            .get(key)
            .copied()
            .unwrap_or_else(|| panic!("line {} has no [{key}] parameter", self.line))
    }

    pub fn optional_field(&self, key: &str) -> Option<&'a str> {
        let mut values = self.values(key);
        let value = values.next();
        assert!(
            values.next().is_none(),
            "duplicate {key} on line {}",
            self.line
        );
        value
    }

    fn values<'s>(&'s self, key: &'s str) -> impl Iterator<Item = &'a str> + 's {
        self.fields
            .iter()
            .filter_map(move |&(name, value)| (name == key).then_some(value))
    }

    pub fn number(&self, key: &str) -> usize {
        self.field(key)
            .parse()
            .unwrap_or_else(|_| panic!("line {} has invalid {key}", self.line))
    }

    pub fn bytes(&self, key: &str) -> Vec<u8> {
        decode_hex(self.field(key), format_args!("line {} {key}", self.line))
    }

    pub fn repeated_bytes(&self, key: &str) -> Vec<Vec<u8>> {
        self.values(key)
            .map(|value| decode_hex(value, format_args!("line {} {key}", self.line)))
            .collect()
    }
}

pub fn decode_hex(value: &str, context: impl std::fmt::Display) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "{context}: odd-length hex");
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(pair, 16).unwrap_or_else(|_| panic!("{context}: invalid hex"))
        })
        .collect()
}

/// CAVP records are separated by blank lines. Headers apply to the following records.
pub fn records(data: &str) -> Vec<Record<'_>> {
    let mut result = Vec::new();
    let mut group = "";
    let mut label = "";
    let mut parameters = BTreeMap::new();
    let mut record = Record::new(1);
    for (offset, line) in data.lines().enumerate() {
        let line_number = offset + 1;
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let header = line
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'));
        if let Some(header) = header {
            if !record.fields.is_empty() {
                result.push(record);
            }
            record = Record::new(line_number);
            group = header.trim();
            if let Some((key, value)) = group.split_once('=') {
                parameters.insert(key.trim(), value.trim());
            } else {
                label = group;
                parameters.clear();
            }
        } else if line.is_empty() {
            if !record.fields.is_empty() {
                result.push(record);
                record = Record::new(line_number);
            }
        } else if line == "FAIL" {
            record.failed = true;
        } else {
            let (key, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("unrecognized CAVP field on line {line_number}"));
            if record.fields.is_empty() {
                record.group = group;
                record.label = label;
                record.parameters = parameters.clone();
                record.line = line_number;
            }
            record.fields.push((key.trim(), value.trim()));
        }
    }
    if !record.fields.is_empty() {
        result.push(record);
    }
    assert!(!result.is_empty(), "empty CAVP corpus");
    result
}
