//! What a scan makes of an audit database it did not write in this run.
//!
//! The default database sits inside the scanned tree, so the tree can supply
//! it: as a file whose recorded runs are chosen as this run's predecessor or
//! answer for it, or as a link that has the scan write somewhere else. Neither
//! may decide anything about a run that distrusts the tree, and a run that
//! trusts it still records its own counts whenever they changed.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;

const CHECKSUM_RS: &str = "pub fn checksum(data: &[u8]) -> u32 {
    let mut total: u32 = 0;
    for byte in data {
        total = total.wrapping_mul(31).wrapping_add(u32::from(*byte));
        total ^= total >> 7;
    }
    total
}
";

fn cmd() -> Command {
    Command::cargo_bin("codehelion").expect("binary should build")
}

/// A tree holding one verbatim Rust clone pair.
fn pair() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("one.rs"), CHECKSUM_RS).unwrap();
    std::fs::write(
        src.join("two.rs"),
        CHECKSUM_RS.replace("checksum(", "checksum_copy("),
    )
    .unwrap();
    dir
}

/// Scan `root` with `extra` and parse the JSON report.
fn scan_json(root: &Path, extra: &[&str]) -> Value {
    let output = cmd()
        .current_dir(root)
        .args(["scan", ".", "--format", "json"])
        .args(extra)
        .output()
        .expect("run scan");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("stdout is one JSON document")
}

/// The tree already holds a database recording a run that matches this one
/// in every respect a reuse check reads — written by an earlier scan of this
/// very tree, which is the most a tree could forge. A distrusting scan neither
/// answers with it nor compares with it: it analyses the files itself.
#[test]
fn a_database_the_tree_holds_is_not_read_back_under_untrusted() {
    let dir = pair();
    let planted = scan_json(dir.path(), &["--untrusted"]);
    let planted_run = planted["run"]["run_id"].as_i64().expect("a recorded run");
    assert!(dir.path().join(".codehelion/audit.db").is_file());

    let scanned = scan_json(dir.path(), &["--untrusted"]);
    assert_ne!(scanned["run"]["reused"], true, "{scanned}");
    assert_ne!(scanned["run"]["run_id"], planted_run);
    assert!(
        scanned["summary"].get("changes").is_none(),
        "the planted run was compared with: {scanned}"
    );
    assert_eq!(scanned["summary"]["files"]["total"], 2);
}

/// A database the operator named outside the tree is theirs, so its history
/// still answers a distrusting scan.
#[test]
fn an_operator_database_outside_the_tree_still_answers_under_untrusted() {
    let dir = pair();
    let state = tempfile::tempdir().expect("state dir");
    let db = state.path().join("audit.db");
    let db = db.to_str().expect("UTF-8 temp path");

    let first = scan_json(dir.path(), &["--untrusted", "--db", db]);
    let second = scan_json(dir.path(), &["--untrusted", "--db", db]);
    assert_eq!(second["run"]["reused"], true, "{second}");
    assert_eq!(second["run"]["run_id"], first["run"]["run_id"]);
    assert!(!dir.path().join(".codehelion").exists());
}

/// The state directory planted as a link out of the repository would have the
/// scan create and lock its database wherever the tree pointed.
#[cfg(unix)]
#[test]
fn a_state_directory_linked_out_of_the_tree_is_refused() {
    let dir = pair();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let outside = tempfile::tempdir().expect("outside dir");
    std::os::unix::fs::symlink(outside.path(), dir.path().join(".codehelion")).unwrap();

    let output = cmd()
        .current_dir(dir.path())
        .args(["scan", ".", "--format", "json"])
        .output()
        .expect("run scan");
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing database path"), "{stderr}");
    assert_eq!(
        std::fs::read_dir(outside.path()).unwrap().count(),
        0,
        "the scan wrote outside the tree"
    );
}

/// A file the scan now drops as binary leaves the compared tree as it was, but
/// changes what the run reports about itself, so the earlier run cannot stand
/// in for it; once nothing changes again, the new run answers.
#[test]
fn a_run_whose_exclusions_changed_records_its_own_counts() {
    let dir = pair();
    let first = scan_json(dir.path(), &[]);
    assert_eq!(first["summary"]["excluded"]["binary"], 0);

    std::fs::write(dir.path().join("src/blob.rs"), b"fn x() {}\0\x01\x02").unwrap();
    let second = scan_json(dir.path(), &[]);
    assert_ne!(second["run"]["reused"], true, "{second}");
    assert_ne!(second["run"]["run_id"], first["run"]["run_id"]);
    assert_eq!(second["summary"]["excluded"]["binary"], 1);

    let third = scan_json(dir.path(), &[]);
    assert_eq!(third["run"]["reused"], true, "{third}");
    assert_eq!(third["run"]["run_id"], second["run"]["run_id"]);
    assert_eq!(third["summary"]["excluded"]["binary"], 1);
}
