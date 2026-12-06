//! scancipher: the umbrella crate of the scancipher-rs project.
//!
//! It re-exports the scan engine from `scancipher-core`, so library
//! users can depend on `scancipher` directly and write
//! `scancipher::models::ScanReport`. The command line tool is the
//! separate `scancipher-rs` binary crate.

pub use scancipher_core::*;

#[cfg(test)]
mod tests {
    #[test]
    fn umbrella_reexports_the_engine() {
        assert_eq!(crate::SCHEMA_VERSION, scancipher_core::SCHEMA_VERSION);
    }
}
