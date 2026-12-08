//! Test scratch directories. The directory is removed when the guard
//! drops, a panicking test included. Shared by the unit tests and,
//! through `#[path]`, by the integration tests of this crate.

// Each test target uses its own subset of this module.
#![allow(dead_code)]

use std::ops::Deref;
use std::path::Path;

/// An owned scratch directory that reads as a `Path`.
pub struct Scratch(tempfile::TempDir);

impl Scratch {
    /// A fresh directory under the system temporary directory.
    pub fn new(prefix: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    /// A fresh directory under `parent`.
    pub fn new_in(parent: &Path, prefix: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("{prefix}-"))
            .tempdir_in(parent)
            .expect("the scratch directory creates");
        Self(dir)
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        self.0.path()
    }
}
