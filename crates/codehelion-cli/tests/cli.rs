//! End-to-end tests that run the compiled binary.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use assert_cmd::Command;
use fs2::FileExt;
use object::write::{Object as WriteObject, StandardSection, Symbol, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};
use predicates::prelude::*;
use std::fs::OpenOptions;

fn cmd() -> Command {
    Command::cargo_bin("codehelion").expect("binary should build")
}

/// A temporary directory, spelled the way the commands under test spell it.
///
/// [`std::fs::canonicalize`] answers a Windows path in the verbatim `\\?\`
/// form. No command prints that form: each resolves the path it was given
/// through [`codehelion_core::paths::canonical`], which drops the prefix
/// wherever the ordinary spelling names the same file. A fixture built from
/// the other form therefore expects a path that appears in no output, and the
/// test fails on Windows for a reason that has nothing to do with what it is
/// checking.
fn resolved_root(directory: &tempfile::TempDir) -> std::path::PathBuf {
    codehelion_core::paths::canonical(directory.path()).expect("resolve temp dir")
}

fn macho_fixture() -> Vec<u8> {
    let mut object = WriteObject::new(
        BinaryFormat::MachO,
        Architecture::X86_64,
        Endianness::Little,
    );
    let text = object.section_id(StandardSection::Text);
    let offset = object.append_section_data(text, &[0x90, 0xc3], 1);
    object.add_symbol(Symbol {
        name: b"render".to_vec(),
        value: offset,
        size: 2,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    object.write().expect("write Mach-O fixture")
}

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

/// The build variant fingerprint an artifact command derives from a manifest.
fn build_variant_fingerprint(manifest: &str) -> codehelion_store::BuildVariantFingerprint {
    use codehelion_artifact::ArtifactFingerprint;
    use codehelion_store::BuildVariantFingerprint;

    let value: serde_json::Value = serde_json::from_str(manifest).expect("manifest is JSON");
    let normalized = serde_json::to_vec(&value).expect("manifest normalizes");
    BuildVariantFingerprint::from_bytes(
        ArtifactFingerprint::from_content("artifact-build-variant", &normalized).as_bytes(),
    )
}

/// Record one more analysis of `WASM` carrying a saved estimate for one clone
/// group of `source_run`.
fn seed_saved_estimate(database: &std::path::Path, source_run: i64, started_at: &str) {
    use codehelion_artifact::ArtifactBackend;
    use codehelion_artifact::wasm::WasmBackend;
    use codehelion_store::artifact::{
        ARTIFACT_ANALYSIS_CLONE_GROUP_SAVINGS_SCHEMA_VERSION,
        ARTIFACT_ANALYSIS_CORRELATION_SCHEMA_VERSION, ArtifactAnalysisCloneGroupSavings,
        ArtifactAnalysisCorrelation, ArtifactAnalysisSavingsConfidence, ArtifactAnalysisSnapshot,
    };
    use codehelion_store::{BuildVariantFingerprint, Store};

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

#[path = "cli/argument_validation.rs"]
mod argument_validation;
#[path = "cli/artifact.rs"]
mod artifact;
#[path = "cli/artifact_size.rs"]
mod artifact_size;
#[path = "cli/cache.rs"]
mod cache;
#[path = "cli/config.rs"]
mod config;
#[path = "cli/database_schema.rs"]
mod database_schema;
#[path = "cli/docs_wording.rs"]
mod docs_wording;
#[path = "cli/doctor.rs"]
mod doctor;
#[path = "cli/help_and_arguments.rs"]
mod help_and_arguments;
#[path = "cli/scan_command.rs"]
mod scan_command;
