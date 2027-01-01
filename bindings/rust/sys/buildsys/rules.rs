// SPDX-License-Identifier: GPL-2.0-or-later
//! Selector dependencies declared in `rules.toml`.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    rule: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    when: Vec<String>,
    requires: Vec<Vec<String>>,
    message: String,
}

struct Selection<'a> {
    selected: &'a BTreeSet<String>,
    native: &'a BTreeSet<&'a str>,
}

impl Selection<'_> {
    fn has(&self, term: &str) -> bool {
        if term.starts_with("TC_") {
            return self.native.contains(term);
        }
        match term.split_once('*') {
            None => self.selected.contains(term),
            Some((prefix, suffix)) => self.selected.iter().any(|id| {
                id.len() >= prefix.len() + suffix.len()
                    && id.starts_with(prefix)
                    && id.ends_with(suffix)
            }),
        }
    }
}

// Reject a misspelled selector, which would silently disable its rule.
fn check_names<T>(rules: &Rules, known: &BTreeMap<String, T>) {
    let terms = rules
        .rule
        .iter()
        .flat_map(|rule| rule.when.iter().chain(rule.requires.iter().flatten()));
    for term in terms.flat_map(|term| term.split('+')) {
        if !term.starts_with("TC_") && !term.contains('*') {
            assert!(known.contains_key(term), "rules.toml names unknown {term}");
        }
    }
}

/// Stop with the rule's message when the selection lacks a dependency.
pub fn check<T>(selected: &BTreeSet<String>, native: &BTreeSet<&str>, known: &BTreeMap<String, T>) {
    let rules: Rules = toml::from_str(include_str!("../rules.toml")).expect("invalid rules.toml");
    check_names(&rules, known);
    let selection = Selection { selected, native };
    for rule in &rules.rule {
        if !rule.when.iter().all(|term| selection.has(term)) {
            continue;
        }
        let met = rule.requires.iter().all(|alternatives| {
            alternatives
                .iter()
                .any(|group| group.split('+').all(|term| selection.has(term)))
        });
        assert!(met, "{}", rule.message);
    }
}
