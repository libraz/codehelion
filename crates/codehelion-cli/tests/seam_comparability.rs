//! What decides whether two recorded seam generations are compared, and what
//! every seam output states about the range it was taken over.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use assert_cmd::Command;
use codehelion_fixtures::git::{PlannedCommit, plant};
use predicates::prelude::*;

/// The command under test.
fn cmd() -> Command {
    Command::cargo_bin("codehelion").expect("the binary this repository builds")
}

/// A seam ledger naming two directories that are meant to move together.
const LEDGER: &str = r#"
[[seam]]
id = "pair"
members = ["left/**", "right/**"]
"#;

/// A repository with a short history and the ledger above.
fn planted(root: &Path) {
    plant(
        root,
        &[
            PlannedCommit {
                subject: "feat: start both sides",
                writes: &[("left/a.txt", "one\n"), ("right/a.txt", "one\n")],
                removes: &[],
            },
            PlannedCommit {
                subject: "feat: teach the left side a rule",
                writes: &[("left/a.txt", "one\ntwo\n")],
                removes: &[],
            },
            PlannedCommit {
                subject: "fix: carry the rule to the right side",
                writes: &[("right/a.txt", "one\ntwo\n")],
                removes: &[],
            },
        ],
    )
    .expect("planting a fixture repository");
    std::fs::write(root.join("codehelion.toml"), LEDGER).expect("writing the ledger");
}

/// Run a command under `root` and parse its JSON standard output.
fn json_of(root: &Path, args: &[&str]) -> serde_json::Value {
    let output = cmd()
        .args(args)
        .arg("--path")
        .arg(root)
        .args(["--format", "json"])
        .output()
        .expect("run the command");
    assert!(output.status.success(), "{args:?}: {output:?}");
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

/// Run a command under `root` and return its text standard output.
fn text_of(root: &Path, args: &[&str]) -> String {
    let output = cmd()
        .args(args)
        .arg("--path")
        .arg(root)
        .output()
        .expect("run the command");
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

#[test]
fn tuning_a_suggest_only_threshold_keeps_the_since_line() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    planted(root);

    cmd().arg("scan").arg(root).assert().success();
    cmd().args(["seam", "--path"]).arg(root).assert().success();
    std::fs::write(
        root.join("codehelion.toml"),
        format!("{LEDGER}\n[seam-tracking]\nmin-support = 4\nmin-coupling = 0.9\n"),
    )
    .expect("tuning the suggestion thresholds");
    cmd().args(["seam", "--path"]).arg(root).assert().success();

    let report = json_of(root, &["report"]);
    assert_eq!(report["seam"]["since_seam_run_id"], 1, "{report}");
}

#[test]
fn changing_an_evaluation_setting_ends_the_comparison() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    planted(root);

    cmd().arg("scan").arg(root).assert().success();
    cmd().args(["seam", "--path"]).arg(root).assert().success();
    std::fs::write(
        root.join("codehelion.toml"),
        format!("{LEDGER}\n[seam-tracking]\nbreach-window = 2\n"),
    )
    .expect("changing the breach window");
    cmd().args(["seam", "--path"]).arg(root).assert().success();

    let report = json_of(root, &["report"]);
    assert!(report["seam"]["since_seam_run_id"].is_null(), "{report}");
}

#[test]
#[allow(
    clippy::disallowed_types,
    reason = "the shallow clone is made by git itself"
)]
fn a_shallow_clone_is_never_recorded_as_a_generation() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let origin = directory.path().join("origin");
    std::fs::create_dir_all(&origin).expect("origin directory");
    planted(&origin);
    let source = format!("file://{}", origin.display());
    let cloned = std::process::Command::new("git")
        .current_dir(directory.path())
        .args(["clone", "--quiet", "--depth", "2", &source, "shallow"])
        .status()
        .expect("run git");
    assert!(cloned.success(), "git clone failed");
    let shallow = directory.path().join("shallow");

    let document = json_of(&shallow, &["seam"]);
    assert_eq!(document["shallow"], true, "{document}");
    assert!(
        !shallow.join(".codehelion").join("audit.db").exists(),
        "a shallow range was recorded"
    );
    cmd()
        .args(["seam", "--path"])
        .arg(&shallow)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "history is cut by a shallow clone",
        ));
}

#[test]
fn seam_output_states_its_range_and_settings_in_text_and_json() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    planted(root);

    for args in [&["seam", "--no-record"][..], &["seam", "--suggest"][..]] {
        let text = text_of(root, args);
        assert!(text.contains("over 3 commits, "), "{args:?}: {text}");
        assert!(text.contains("(settings "), "{args:?}: {text}");
        let document = json_of(root, args);
        assert_eq!(document["shallow"], false, "{args:?}: {document}");
        assert_eq!(document["range"]["commits"], 3, "{args:?}: {document}");
        assert!(document["settings_digest"].is_string(), "{document}");
    }
}

#[test]
fn an_empty_ledger_seam_report_still_states_its_range() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    planted(root);
    std::fs::write(root.join("codehelion.toml"), "").expect("emptying the ledger");

    let text = text_of(root, &["seam", "--no-record"]);
    assert!(text.contains("seams: none written down"), "{text}");
    assert!(text.contains("over 3 commits, "), "{text}");
}

#[test]
fn guard_json_does_not_report_a_zero_for_a_change_it_did_not_read() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory.path();
    planted(root);
    std::fs::write(root.join("codehelion.toml"), "").expect("emptying the ledger");

    let document = json_of(root, &["guard"]);
    assert!(document["changed_paths"].is_null(), "{document}");
    assert_eq!(document["ledger_seams"], 0);
}
