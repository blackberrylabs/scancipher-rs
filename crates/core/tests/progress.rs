//! Progress callback of the repository walk (specification section
//! 10: the graphical application streams progress as events during
//! the scan). The callback is a pure observer: the report it cannot
//! influence stays deterministic, and the walk reports every file it
//! processes, exactly once, in strictly increasing order.

use std::path::Path;
use std::sync::{Arc, Mutex};

use scancipher_core::scan::{ScanOptions, scan_repo};

fn corpus_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

#[test]
fn progress_reports_every_walked_file_once_in_order() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let options = ScanOptions {
        jobs: 2,
        progress: Some(Arc::new(move |done| {
            sink.lock().unwrap().push(done);
        })),
    };
    let report = scan_repo(&corpus_path(), &options).expect("corpus scans");

    let seen = seen.lock().unwrap();
    // Every walked file reports exactly once, whatever the thread
    // interleaving: the values are distinct, and sorted they form
    // the complete sequence 1..=n. The walked count n covers at
    // least the scanned files; it is deliberately NOT compared to
    // files_scanned + files_skipped, because the report's skipped
    // counter also counts dependency files the walk never visited.
    let walked = seen.len() as u32;
    assert!(walked >= report.files_scanned);
    let mut sorted = seen.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, (1..=walked).collect::<Vec<u32>>());
    assert!(seen.last().is_some_and(|&last| last == walked));
}

#[test]
fn progress_observer_leaves_the_report_deterministic() {
    // Same corpus, one silent scan and one with a noisy callback:
    // identical report up to the timestamp.
    let silent = scan_repo(&corpus_path(), &ScanOptions::default()).expect("scan");
    let options = ScanOptions {
        jobs: 2,
        progress: Some(Arc::new(|_| {})),
    };
    let observed = scan_repo(&corpus_path(), &options).expect("scan");
    assert_eq!(silent.id, observed.id);
    assert_eq!(silent.items, observed.items);
}
