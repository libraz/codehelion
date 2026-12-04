//! Every scalar fact a report states reaches its text, CSV and JSON renderings.

use super::*;

/// The value a JSON field carries, spelled as the fact table spells it.
fn json_fact(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Array(items) if items.is_empty() => None,
        serde_json::Value::Array(items) => Some(
            items
                .iter()
                .map(|item| item.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        other => Some(other.to_string()),
    }
}

/// Check every fact of `facts` against one report's three renderings.
fn assert_facts_reach_every_rendering<R: Serialize>(
    facts: &[ReportFact<R>],
    report: &R,
    header: &[&str],
    text: &str,
    csv: &str,
) {
    let json = serde_json::to_value(report).unwrap();
    let mut records = csv.lines();
    let columns = artifact_csv_fields(records.next().unwrap());
    let summary = artifact_csv_fields(records.next().unwrap());
    assert_eq!(columns, header);
    for fact in facts {
        let value = (fact.value)(report);
        assert!(value.is_some(), "the fixture states no {}", fact.column);
        assert_eq!(
            header
                .iter()
                .filter(|column| **column == fact.column)
                .count(),
            1,
            "{} names one column",
            fact.column
        );
        let index = header
            .iter()
            .position(|column| *column == fact.column)
            .unwrap();
        assert_eq!(
            summary[index],
            value.clone().unwrap(),
            "CSV {}",
            fact.column
        );
        assert_eq!(
            json.pointer(fact.json_pointer).and_then(json_fact),
            value,
            "JSON {}",
            fact.json_pointer
        );
        let line = format!("{}: {}", fact.label, value.unwrap());
        assert!(
            text.lines().any(|candidate| candidate == line),
            "text {line}\n{text}"
        );
    }
}

#[test]
fn every_artifact_fact_reaches_text_csv_and_json() {
    let mut artifact = ArtifactIr::empty(BinaryFormat::MachO, b"fixture");
    artifact.architecture = Some("arm64".to_owned());
    artifact.skipped_architectures = vec!["x86_64".to_owned(), "arm64e".to_owned()];
    let report = ArtifactReport::from_ir(
        std::path::Path::new("fixture.dylib"),
        &artifact,
        Some(5),
        None,
    );
    let mut text = Vec::new();
    render_text(&report, false, &mut text).unwrap();
    let mut csv = Vec::new();
    render_csv(&report, &mut csv).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("analysis: 5"), "{text}");
    assert_facts_reach_every_rendering(
        ARTIFACT_FACTS,
        &report,
        ARTIFACT_CSV_HEADER,
        &text,
        &String::from_utf8(csv).unwrap(),
    );
}

#[test]
fn every_comparison_fact_reaches_text_csv_and_json() {
    let side = |bytes: &[u8], architecture: &str| {
        let mut artifact = ArtifactIr::empty(BinaryFormat::MachO, bytes);
        artifact.architecture = Some(architecture.to_owned());
        artifact.skipped_architectures = vec!["x86_64".to_owned()];
        artifact
    };
    let variant = |path: &str| ComparisonBuildVariant {
        manifest_path: path.to_owned(),
        fingerprint: "cd".repeat(16),
    };
    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.dylib"),
        &side(b"before", "arm64"),
        Some(variant("before.json")),
        std::path::Path::new("after.dylib"),
        &side(b"after", "arm64"),
        Some(variant("after.json")),
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    assert_facts_reach_every_rendering(
        COMPARISON_FACTS,
        &report,
        COMPARE_CSV_HEADER,
        &String::from_utf8(text).unwrap(),
        &String::from_utf8(csv).unwrap(),
    );
}

/// The summary record of one rendered artifact CSV.
fn artifact_summary(report: &ArtifactReport) -> Vec<String> {
    artifact_csv_records_of(report, "summary")
        .pop()
        .expect("one summary record")
}

/// The column a header names.
fn header_index(header: &[&str], name: &str) -> usize {
    header
        .iter()
        .position(|column| *column == name)
        .unwrap_or_else(|| unreachable!("the header has no {name} column"))
}

/// A JSON value as the fact tables spell it.
fn spelled(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Every correlation fact text states reaches the CSV summary and the JSON
/// report, and a report without correlation leaves them all empty.
#[test]
fn every_correlation_fact_reaches_csv_and_json() {
    let artifact = resolved_call_graph_artifact();
    let report = ArtifactReport::from_ir(FilePath::new("fixture.wasm"), &artifact, None, None)
        .with_correlation(Some(populated_correlation()));
    let json = serde_json::to_value(&report).unwrap();
    let summary = artifact_summary(&report);
    let text = rendered_text(&report, false);
    assert!(text.contains("source correlation: scan 7"), "{text}");
    assert!(
        text.contains("source identities: 2, 1 without artifact evidence"),
        "{text}"
    );
    assert!(text.contains("  stripped: 1"), "{text}");
    assert!(text.contains("  dead_code: 1"), "{text}");
    for fact in CORRELATION_FACTS {
        let value = (fact.value)(&report).expect("the fixture carries a correlation");
        assert_eq!(
            summary[header_index(ARTIFACT_CSV_HEADER, fact.column)],
            value,
            "CSV {}",
            fact.column
        );
        assert_eq!(
            spelled(json.pointer(fact.json_pointer).unwrap()),
            value,
            "JSON {}",
            fact.json_pointer
        );
    }

    let bare = ArtifactReport::from_ir(FilePath::new("fixture.wasm"), &artifact, None, None);
    let summary = artifact_summary(&bare);
    for fact in CORRELATION_FACTS {
        assert_eq!((fact.value)(&bare), None, "{}", fact.column);
        assert_eq!(
            summary[header_index(ARTIFACT_CSV_HEADER, fact.column)],
            "",
            "CSV {}",
            fact.column
        );
    }
}

/// An analysis that was withheld reads differently from one that found
/// nothing, in the CSV as it does in text.
#[test]
fn csv_states_when_normalization_and_dead_code_are_unavailable() {
    let unavailable = ArtifactReport::from_ir(
        FilePath::new("fixture.dylib"),
        &ArtifactIr::empty(BinaryFormat::MachO, b"fixture"),
        None,
        None,
    );
    assert!(!unavailable.capabilities.normalized_duplicates);
    assert!(unavailable.dead_code.is_none());
    let computed = ArtifactReport::from_ir(
        FilePath::new("fixture.wasm"),
        &resolved_call_graph_artifact(),
        None,
        None,
    );
    for report in [&unavailable, &computed] {
        let json = serde_json::to_value(report).unwrap();
        let summary = artifact_summary(report);
        let text = rendered_text(report, false);
        for fact in CAPABILITY_FACTS {
            let value = (fact.value)(report).unwrap();
            assert_eq!(
                summary[header_index(ARTIFACT_CSV_HEADER, fact.column)],
                value,
                "CSV {}",
                fact.column
            );
            assert_eq!(spelled(json.pointer(fact.json_pointer).unwrap()), value);
        }
        let reason = summary[column::DEAD_CODE_UNAVAILABLE_REASON].clone();
        assert_eq!(reason.is_empty(), report.dead_code.is_some());
        assert_eq!(
            text.contains("normalized unavailable"),
            !report.capabilities.normalized_duplicates,
            "{text}"
        );
        if report.dead_code.is_none() {
            assert_eq!(reason, dead_code_unavailability(report));
            assert!(
                text.contains(&format!("dead code: unavailable ({reason})")),
                "{text}"
            );
        }
    }
}

/// A symbol record carries every field the JSON symbol does.
#[test]
fn csv_symbol_records_carry_exported_and_size_inferred() {
    let mut artifact = resolved_call_graph_artifact();
    artifact.symbols[0].exported = true;
    artifact.symbols[0].size_inferred = true;
    artifact.symbols[1].exported = false;
    artifact.symbols[1].size_inferred = false;
    let report = ArtifactReport::from_ir(FilePath::new("fixture.wasm"), &artifact, None, None);
    let json = serde_json::to_value(&report).unwrap();
    let records = artifact_csv_records_of(&report, "symbol");
    assert_eq!(records.len(), report.symbols.len());
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record[column::EXPORTED],
            spelled(&json["symbols"][index]["exported"])
        );
        assert_eq!(
            record[column::SIZE_INFERRED],
            spelled(&json["symbols"][index]["size_inferred"])
        );
    }
    assert_eq!(records[0][column::EXPORTED], "true");
    assert_eq!(records[0][column::SIZE_INFERRED], "true");
    assert_eq!(records[1][column::EXPORTED], "false");
}

/// Each side's size classification and the statements qualifying it reach
/// compare text, CSV and JSON.
#[test]
fn every_comparison_size_fact_reaches_text_csv_and_json() {
    let side = |grown: u64| {
        let mut artifact = resolved_call_graph_artifact();
        artifact.symbols[0].size += grown;
        artifact.architecture = Some("arm64".to_owned());
        artifact.skipped_architectures = vec!["x86_64".to_owned()];
        artifact
    };
    let report = ArtifactComparisonReport::new(
        FilePath::new("before.dylib"),
        &side(0),
        None,
        FilePath::new("after.dylib"),
        &side(2),
        None,
    );
    let json = serde_json::to_value(&report).unwrap();
    let text = rendered_compare_text(&report);
    let summary = compare_csv_records(&report)
        .into_iter()
        .find(|record| record[compare_column::RECORD_TYPE] == "summary")
        .expect("one summary record");
    for fact in COMPARISON_SIZE_FACTS {
        let value = (fact.value)(&report).expect("every size is stated");
        assert_eq!(
            summary[header_index(COMPARE_CSV_HEADER, fact.column)],
            value,
            "CSV {}",
            fact.column
        );
        let line = format!("{}: {value}", fact.label);
        assert!(text.lines().any(|candidate| candidate == line), "{line}");
        let stated = json.pointer(fact.json_pointer).unwrap();
        if fact.column.ends_with("_confidence") {
            assert!(
                spelled(stated).eq_ignore_ascii_case(&value),
                "{}",
                fact.column
            );
        } else if stated.is_null() {
            assert_eq!(value, "unavailable", "{}", fact.column);
        } else {
            assert_eq!(spelled(stated), value, "{}", fact.column);
        }
    }

    let csv = compare_csv_records(&report);
    for (scope, label, side) in [
        ("before_sizes", "before size assumption", &report.before),
        ("after_sizes", "after size assumption", &report.after),
    ] {
        assert_ne!(side.sizes.assumptions, Vec::<String>::new());
        for statement in &side.sizes.assumptions {
            assert!(text.contains(&format!("{label}: {statement}")), "{text}");
            assert!(
                csv.iter().any(|record| {
                    record[compare_column::ASSUMPTION_SCOPE] == scope
                        && record[compare_column::ASSUMPTION] == *statement
                }),
                "{scope}: {statement}"
            );
        }
    }
}
