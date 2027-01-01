// SPDX-License-Identifier: GPL-2.0-or-later
//! Public test vectors read by the examples.

use std::path::PathBuf;

/// A directory under `tests/vectors`. The first program argument replaces the
/// root, which defaults to the vectors of this repository checkout.
pub struct Vectors(PathBuf);

impl Vectors {
    pub fn open(directory: &str) -> Self {
        let root = std::env::args_os().nth(1).map_or_else(
            || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tests/vectors"),
            PathBuf::from,
        );
        Self(root.join(directory))
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>, String> {
        let path = self.0.join(name);
        std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))
    }
}
