//! Rejections decided from the command line alone, calibration measurements
//! that are the same measurement however often the artifact was analysed, and
//! the database a baseline reads.

use super::*;
use codehelion_artifact::wasm::WasmBackend;
use codehelion_artifact::{ArtifactBackend, ArtifactFingerprint};
use codehelion_store::artifact::{
    ARTIFACT_ANALYSIS_CLONE_GROUP_SAVINGS_SCHEMA_VERSION,
    ARTIFACT_ANALYSIS_CORRELATION_SCHEMA_VERSION, ArtifactAnalysisCloneGroupSavings,
    ArtifactAnalysisCorrelation, ArtifactAnalysisSavingsConfidence, ArtifactAnalysisSnapshot,
};
use codehelion_store::{BuildVariantFingerprint, Store, fingerprint_hex};

/// The smallest byte sequence every backend recognises as a WASM module.
const WASM: &[u8] = b"\0asm\x01\0\0\0";

/// Two copies of one function, enough for a scan to record a clone group.
const DUPLICATED: &str = "pub fn first(values: &[i64], limit: i64) -> i64 {
    let mut total = 0;
    for value in values {
        if *value > limit {
            total += value * 2;
        } else {
            total -= value;
        }
    }
    total
}

pub fn second(values: &[i64], limit: i64) -> i64 {
    let mut total = 0;
    for value in values {
        if *value > limit {
            total += value * 2;
        } else {
            total -= value;
        }
    }
    total
}
";

/// A build description the operator writes; its contents are theirs to choose.
const BUILD_VARIANT: &str = "{\"profile\":\"release\",\"target\":\"wasm32\"}\n";

/// The clone group the seeded estimate is about.
const CLONE_GROUP: [u8; 16] = [3; 16];

fn exit_code(output: &std::process::Output) -> Option<i32> {
    output.status.code()
}

/// A scan option the command line alone refuses is refused before the
/// database directory or its lock exist, in every mode.
#[test]
fn a_zero_job_count_is_refused_before_any_database_work() {
    let directory = tempfile::tempdir().expect("temp dir");
    std::fs::write(directory.path().join("lib.rs"), DUPLICATED).expect("write source");
    for mode in ["fast", "structural", "semantic"] {
        let output = cmd()
            .current_dir(directory.path())
            .args([
                "scan",
                ".",
                "--mode",
                mode,
                "--jobs",
                "0",
                "--db",
                "missing/audit.db",
            ])
            .output()
            .expect("run scan");
        assert_eq!(exit_code(&output), Some(2), "{mode}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--jobs must be at least 1"),
            "{mode}: {stderr}"
        );
        assert!(
            !directory.path().join("missing").exists(),
            "{mode}: the refused scan created the database directory"
        );
    }
}

/// A compilation database only semantic analysis reads, so naming one for
/// another mode is refused with the mode named.
#[test]
fn a_compilation_database_is_refused_outside_semantic_mode() {
    let directory = tempfile::tempdir().expect("temp dir");
    std::fs::write(directory.path().join("lib.rs"), DUPLICATED).expect("write source");
    for mode in ["fast", "structural"] {
        let output = cmd()
            .current_dir(directory.path())
            .args([
                "scan",
                ".",
                "--mode",
                mode,
                "--compile-commands",
                "compile_commands.json",
                "--db",
                "missing/audit.db",
            ])
            .output()
            .expect("run scan");
        assert_eq!(exit_code(&output), Some(2), "{mode}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "--compile-commands has nothing to act on in {mode} mode"
            )),
            "{mode}: {stderr}"
        );
        assert!(!directory.path().join("missing").exists(), "{mode}");
    }
}

/// Every text-view-only flag is refused with a machine-readable format, on
/// the scan and on the replay.
#[test]
fn an_identifier_floor_is_refused_with_a_machine_readable_format() {
    let directory = tempfile::tempdir().expect("temp dir");
    std::fs::write(directory.path().join("lib.rs"), DUPLICATED).expect("write source");
    for format in ["json", "sarif"] {
        for command in ["scan", "report"] {
            let mode: &[&str] = if command == "scan" {
                &["--mode", "structural"]
            } else {
                &[]
            };
            let output = cmd()
                .current_dir(directory.path())
                .arg(command)
                .args(mode)
                .args(["--format", format, "--min-identifier-jaccard", "0.5"])
                .output()
                .expect("run command");
            assert_eq!(
                exit_code(&output),
                Some(2),
                "{command} {format}: {output:?}"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("--min-identifier-jaccard applies only to text reports"),
                "{command} {format}: {stderr}"
            );
        }
    }
}

/// A calibration needs both build-variant manifests, and the command line
/// says so before either artifact is read or the database is touched.
#[test]
fn a_calibration_without_both_manifests_is_refused_before_any_input_is_read() {
    let directory = tempfile::tempdir().expect("temp dir");
    let root = directory.path();
    let database = root.join("missing").join("audit.db");
    let output = cmd()
        .current_dir(root)
        .args([
            "artifact",
            "compare",
            "absent-before.wasm",
            "absent-after.wasm",
            "--source-run",
            "1",
            "--clone-group",
            "deadbeef",
            "--db",
            database.to_str().expect("UTF-8 database path"),
        ])
        .output()
        .expect("run artifact compare");
    assert_eq!(exit_code(&output), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("calibration requires --before-build-variant"),
        "{stderr}"
    );
    assert!(!root.join("missing").exists(), "the database was touched");
}

/// The build variant fingerprint an artifact command derives from a manifest.
fn build_variant_fingerprint(manifest: &str) -> BuildVariantFingerprint {
    let value: serde_json::Value = serde_json::from_str(manifest).expect("manifest is JSON");
    let normalized = serde_json::to_vec(&value).expect("manifest normalizes");
    BuildVariantFingerprint::from_bytes(
        ArtifactFingerprint::from_content("artifact-build-variant", &normalized).as_bytes(),
    )
}

/// Record one more analysis of `WASM` carrying a saved estimate for one clone
/// group of `source_run`.
fn seed_saved_estimate(database: &std::path::Path, source_run: i64, started_at: &str) {
    let variant = build_variant_fingerprint(BUILD_VARIANT);
    let artifact = WasmBackend.parse(WASM).expect("parse the WASM fixture");
    let mut store = Store::open(database).expect("open the audit database");
    store
        .record_artifact_analysis(&ArtifactAnalysisSnapshot {
            schema_version: &artifact.schema_version,
            path: "before.wasm",
            format: "wasm",
            content_fingerprint: artifact.fingerprint.as_bytes(),
            observed_bytes: artifact.observed_bytes,
            ir_json: r#"{"schema_version":"artifact-ir-v1"}"#,
            build_variant_manifest_path: Some("build-variant.json"),
            build_variant_fingerprint: Some(variant),
            started_at,
            finished_at: started_at,
            symbols: &[],
            source_maps: &[],
            containment: None,
            mappings: &[],
            unmapped_symbols: &[],
            unmapped_sources: &[],
            correlation: Some(ArtifactAnalysisCorrelation {
                schema_version: ARTIFACT_ANALYSIS_CORRELATION_SCHEMA_VERSION,
                source_scan_run_id: source_run,
                mapping_count: 0,
                artifact_symbol_count: 0,
                mapped_symbol_count: 0,
                artifact_symbol_bytes: 0,
                mapped_symbol_bytes: 0,
            }),
            clone_group_savings: &[ArtifactAnalysisCloneGroupSavings {
                schema_version: ARTIFACT_ANALYSIS_CLONE_GROUP_SAVINGS_SCHEMA_VERSION.to_owned(),
                source_scan_run_id: source_run,
                clone_group_fingerprint: CLONE_GROUP,
                source_build_variant_fingerprint: BuildVariantFingerprint::from_bytes([5; 16]),
                artifact_build_variant_fingerprint: variant,
                duplicated_bytes: 24,
                estimated_refactor_savings_bytes: 9,
                mapping_confidence: ArtifactAnalysisSavingsConfidence::High,
                clone_confidence: 1.0,
                model_confidence: ArtifactAnalysisSavingsConfidence::Low,
                savings_confidence: ArtifactAnalysisSavingsConfidence::Low,
                model_schema_version: "refactor-savings-model-v1".to_owned(),
                assumptions_json: r#"[{"kind":"inlining_outcome_unknown"}]"#.to_owned(),
            }],
        })
        .expect("record a saved estimate for the clone group");
}

fn count_rows(database: &std::path::Path, table: &str) -> i64 {
    let connection =
        rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open the audit database for reading");
    connection
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count rows")
}

/// A scanned tree with `before.wasm`, `after.wasm` and the build variant
/// beside it, and the run the scan recorded.
fn calibration_fixture(root: &std::path::Path) -> i64 {
    std::fs::write(root.join("lib.rs"), DUPLICATED).expect("write the source fixture");
    std::fs::write(root.join("before.wasm"), WASM).expect("write the earlier artifact");
    std::fs::write(root.join("after.wasm"), WASM).expect("write the later artifact");
    std::fs::write(root.join("build-variant.json"), BUILD_VARIANT).expect("write the variant");
    cmd()
        .current_dir(root)
        .args(["scan", ".", "--db", "audit.db"])
        .assert()
        .success();
    Store::open(&root.join("audit.db"))
        .expect("open the audit database")
        .latest_run()
        .expect("read the recorded run")
        .expect("a recorded run")
        .id
}

fn compare(root: &std::path::Path, source_run: i64, group: &str) -> std::process::Output {
    cmd()
        .current_dir(root)
        .args([
            "artifact",
            "compare",
            "before.wasm",
            "after.wasm",
            "--format",
            "json",
            "--db",
            "audit.db",
            "--source-run",
            &source_run.to_string(),
            "--clone-group",
            group,
            "--before-build-variant",
            "build-variant.json",
            "--after-build-variant",
            "build-variant.json",
        ])
        .output()
        .expect("run artifact compare")
}

/// Analysing the before artifact again does not make the same measurement a
/// second sample.
#[test]
fn re_analysing_the_before_artifact_keeps_one_calibration_sample() {
    let directory = tempfile::tempdir().expect("temp dir");
    let root = directory.path();
    let source_run = calibration_fixture(root);
    let database = root.join("audit.db");
    let group = fingerprint_hex(CLONE_GROUP);

    seed_saved_estimate(&database, source_run, "2026-08-01T00:00:00Z");
    let first = compare(root, source_run, &group);
    assert!(first.status.success(), "{first:?}");
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).expect("JSON report");
    assert_eq!(first["calibration"]["already_recorded"], false, "{first}");

    seed_saved_estimate(&database, source_run, "2026-08-02T00:00:00Z");
    let second = compare(root, source_run, &group);
    assert!(second.status.success(), "{second:?}");
    let second: serde_json::Value = serde_json::from_slice(&second.stdout).expect("JSON report");
    assert_eq!(second["calibration"]["matching_analyses"], 2, "{second}");
    assert_eq!(second["calibration"]["already_recorded"], true, "{second}");
    assert_eq!(
        count_rows(&database, "artifact_analysis_savings_calibration"),
        1,
        "a second analysis of the same artifact made a second sample"
    );
}

/// A group id that matches nothing recorded is a miss in the data, not a
/// malformed command line.
#[test]
fn an_unrecorded_clone_group_prefix_exits_with_the_failure_status() {
    let directory = tempfile::tempdir().expect("temp dir");
    let root = directory.path();
    let source_run = calibration_fixture(root);

    let output = compare(root, source_run, "ffffffff");
    assert_eq!(exit_code(&output), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no clone group with id ffffffff"),
        "{stderr}"
    );
}

/// A scan of a subdirectory of a repository, then a baseline of it, both under
/// `--untrusted`, meet in the same database.
#[test]
fn baseline_under_untrusted_finds_the_run_an_untrusted_scan_recorded() {
    let directory = tempfile::tempdir().expect("temp dir");
    let repository = resolved_root(&directory);
    std::fs::create_dir(repository.join(".git")).expect("mark the repository");
    let subdirectory = repository.join("sub");
    std::fs::create_dir(&subdirectory).expect("create the subdirectory");
    std::fs::write(subdirectory.join("lib.rs"), DUPLICATED).expect("write source");

    cmd()
        .current_dir(&repository)
        .args(["scan", "sub", "--untrusted"])
        .assert()
        .success();
    cmd()
        .current_dir(&repository)
        .args([
            "baseline",
            "create",
            "sub",
            "--untrusted",
            "--file",
            "baseline.json",
        ])
        .assert()
        .success();
    assert!(repository.join("baseline.json").is_file());
}

/// A ceiling that fired is said on the error stream at default verbosity, and
/// a run that hit none says nothing about them.
#[test]
fn a_per_file_ceiling_that_fires_is_named_on_the_error_stream() {
    let directory = tempfile::tempdir().expect("temp dir");
    let root = directory.path();
    std::fs::write(root.join("lib.rs"), DUPLICATED).expect("write source");
    let quiet = cmd()
        .current_dir(root)
        .args(["scan", ".", "--db", "plain.db"])
        .output()
        .expect("run scan");
    assert!(quiet.status.success(), "{quiet:?}");
    let stderr = String::from_utf8_lossy(&quiet.stderr);
    assert!(!stderr.contains("ceiling"), "{stderr}");

    let big = "// filler line to grow the file body\n".repeat(120);
    std::fs::write(root.join("big.rs"), &big).expect("write the oversized file");
    for (name, key, ceiling) in [
        ("size.toml", "max-file-bytes = 1024", "max-file-bytes"),
        ("parse.toml", "parse-timeout-ms = 1", "parse-timeout-ms"),
    ] {
        std::fs::write(root.join(name), format!("[limits]\n{key}\n")).expect("write config");
        let output = cmd()
            .current_dir(root)
            .args(["scan", ".", "--config", name, "--db", "ceiling.db"])
            .output()
            .expect("run scan");
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("file(s) exceeded the {ceiling} ceiling")),
            "{ceiling}: {stderr}"
        );
        let silenced = cmd()
            .current_dir(root)
            .args([
                "scan",
                ".",
                "--config",
                name,
                "--db",
                "ceiling.db",
                "--quiet",
            ])
            .output()
            .expect("run quiet scan");
        let stderr = String::from_utf8_lossy(&silenced.stderr);
        assert!(!stderr.contains("ceiling"), "{ceiling} quiet: {stderr}");
    }
}
