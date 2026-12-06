// SPDX-License-Identifier: GPL-2.0-or-later
use std::{collections::BTreeMap, fs, path::PathBuf};

pub fn corpus(relative: &str) -> String {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = PathBuf::from(root).join(relative);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub struct Record<'a> {
    pub group: &'a str,
    pub line: usize,
    pub failed: bool,
    fields: BTreeMap<&'a str, &'a str>,
}

impl<'a> Record<'a> {
    fn new(group: &'a str, line: usize) -> Self {
        Self {
            group,
            line,
            failed: false,
            fields: BTreeMap::new(),
        }
    }

    pub fn field(&self, key: &str) -> &'a str {
        self.fields
            .get(key)
            .copied()
            .unwrap_or_else(|| panic!("line {} has no {key} field", self.line))
    }

    pub fn optional_field(&self, key: &str) -> Option<&'a str> {
        self.fields.get(key).copied()
    }

    pub fn number(&self, key: &str) -> usize {
        self.field(key)
            .parse()
            .unwrap_or_else(|_| panic!("line {} has invalid {key}", self.line))
    }

    pub fn bytes(&self, key: &str) -> Vec<u8> {
        let value = self.field(key);
        assert_eq!(
            value.len() % 2,
            0,
            "line {} has odd-length {key}",
            self.line
        );
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(pair, 16)
                    .unwrap_or_else(|_| panic!("line {} has invalid {key}", self.line))
            })
            .collect()
    }
}

/// CAVP records are separated by blank lines. Headers apply to the following records.
pub fn records(data: &str) -> Vec<Record<'_>> {
    let mut result = Vec::new();
    let mut record = Record::new("", 1);
    for (offset, line) in data.lines().enumerate() {
        let line_number = offset + 1;
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let header = line
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'));
        if let Some(group) = header {
            if !record.fields.is_empty() {
                result.push(record);
            }
            record = Record::new(group.trim(), line_number);
        } else if line.is_empty() {
            if !record.fields.is_empty() {
                let group = record.group;
                result.push(record);
                record = Record::new(group, line_number);
            }
        } else if line == "FAIL" {
            record.failed = true;
        } else {
            let (key, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("unrecognized CAVP field on line {line_number}"));
            if record.fields.is_empty() {
                record.line = line_number;
            }
            let old = record.fields.insert(key.trim(), value.trim());
            assert!(
                old.is_none(),
                "duplicate {} on line {line_number}",
                key.trim()
            );
        }
    }
    if !record.fields.is_empty() {
        result.push(record);
    }
    assert!(!result.is_empty(), "empty CAVP corpus");
    result
}
