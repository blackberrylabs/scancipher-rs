//! Reads the version of the algorithm reference at build time, so the
//! report's `reference_version` has no second copy of the string.

fn main() {
    println!("cargo::rerun-if-changed=data/algorithms.toml");
    println!("cargo::rerun-if-changed=build.rs");
    let table =
        std::fs::read_to_string("data/algorithms.toml").expect("data/algorithms.toml reads");
    // The top-level keys precede the first table header.
    let version = table
        .lines()
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("data/algorithms.toml starts with a `version = \"...\"` line");
    println!("cargo::rustc-env=SCANCIPHER_REFERENCE_VERSION={version}");
}
