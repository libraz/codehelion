//! Compressed sizes: the three renderings state the same values.

use super::*;
use codehelion_artifact::compression::{CompressedSize, CompressionAlgorithm};

const NOTE: &str = "  note: the compressed size covers the whole artifact; it is not divided among symbols, and an external compressor at the same level can differ by a fraction of a percent";

fn gzip(bytes: u64) -> CompressedSize {
    CompressedSize {
        algorithm: CompressionAlgorithm::Gzip,
        parameters: "level 9".to_owned(),
        encoder: "flate2 (miniz_oxide)".to_owned(),
        bytes,
        without_debug_sections_bytes: None,
    }
}

fn brotli(bytes: u64) -> CompressedSize {
    CompressedSize {
        algorithm: CompressionAlgorithm::Brotli,
        parameters: "quality 11, window 22".to_owned(),
        encoder: "brotli (rust)".to_owned(),
        bytes,
        without_debug_sections_bytes: None,
    }
}

fn measured(sizes: Vec<CompressedSize>) -> ArtifactIr {
    let mut artifact = ArtifactIr::empty(BinaryFormat::Wasm, b"fixture");
    artifact.compressed_sizes = sizes;
    artifact
}

fn report_of(artifact: &ArtifactIr) -> ArtifactReport {
    ArtifactReport::from_ir(FilePath::new("fixture.wasm"), artifact, None, None)
}

fn comparison_of(before: &ArtifactIr, after: &ArtifactIr) -> ArtifactComparisonReport {
    ArtifactComparisonReport::new(
        FilePath::new("before.wasm"),
        before,
        None,
        FilePath::new("after.wasm"),
        after,
        None,
    )
}

#[test]
fn an_analysis_states_each_compressed_size_in_text_json_and_csv() {
    let report = report_of(&measured(vec![gzip(209_710), brotli(180_001)]));

    let text = rendered_text(&report, false);
    assert!(
        text.contains("\ncompressed bytes (gzip, level 9, flate2 (miniz_oxide)): 209710\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "\ncompressed bytes (brotli, quality 11, window 22, brotli (rust)): 180001\n"
        ),
        "{text}"
    );
    assert_eq!(text.matches(NOTE).count(), 1, "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["compressed_sizes"],
        serde_json::json!([
            {
                "algorithm": "gzip",
                "parameters": "level 9",
                "encoder": "flate2 (miniz_oxide)",
                "bytes": 209_710,
                "without_debug_sections_bytes": null,
            },
            {
                "algorithm": "brotli",
                "parameters": "quality 11, window 22",
                "encoder": "brotli (rust)",
                "bytes": 180_001,
                "without_debug_sections_bytes": null,
            },
        ])
    );

    let records = artifact_csv_records_of(&report, "compressed-size");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0][column::COMPRESSION_ALGORITHM], "gzip");
    assert_eq!(records[0][column::COMPRESSION_PARAMETERS], "level 9");
    assert_eq!(
        records[0][column::COMPRESSION_ENCODER],
        "flate2 (miniz_oxide)"
    );
    assert_eq!(records[0][column::COMPRESSED_BYTES], "209710");
    assert_eq!(records[1][column::COMPRESSION_ALGORITHM], "brotli");
    assert_eq!(
        records[1][column::COMPRESSION_PARAMETERS],
        "quality 11, window 22"
    );
    assert_eq!(records[1][column::COMPRESSED_BYTES], "180001");
    // The records follow the summary directly.
    let kinds: Vec<String> = artifact_csv_records(&report)
        .into_iter()
        .map(|record| record[column::RECORD_TYPE].clone())
        .collect();
    assert_eq!(
        &kinds[..3],
        ["summary", "compressed-size", "compressed-size"]
    );
}

#[test]
fn an_analysis_without_a_measurement_states_no_compressed_size_anywhere() {
    let report = report_of(&measured(Vec::new()));

    assert!(!rendered_text(&report, false).contains("compressed bytes"));
    assert!(!rendered_text(&report, false).contains("note: the compressed size"));
    assert_eq!(
        serde_json::to_value(&report).unwrap()["compressed_sizes"],
        serde_json::json!([])
    );
    assert_eq!(artifact_csv_records_of(&report, "compressed-size").len(), 0);
}

#[test]
fn a_comparison_states_the_signed_difference_in_text_json_and_csv() {
    let report = comparison_of(
        &measured(vec![gzip(209_828), brotli(100)]),
        &measured(vec![gzip(209_710), brotli(130)]),
    );

    let text = rendered_compare_text(&report);
    assert!(
        text.contains(
            "\ncompressed bytes (gzip, level 9, flate2 (miniz_oxide)): 209828 before, 209710 after, -118 bytes (smaller)\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "\ncompressed bytes (brotli, quality 11, window 22, brotli (rust)): 100 before, 130 after, +30 bytes (larger)\n"
        ),
        "{text}"
    );
    let data = text.find("data segment bytes:").unwrap();
    let compressed = text.find("compressed bytes (").unwrap();
    assert!(data < compressed, "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["compressed_deltas"][0],
        serde_json::json!({
            "algorithm": "gzip",
            "parameters": "level 9",
            "encoder": "flate2 (miniz_oxide)",
            "before_bytes": 209_828,
            "after_bytes": 209_710,
            "delta_bytes": -118,
            "before_without_debug_sections_bytes": null,
            "after_without_debug_sections_bytes": null,
            "without_debug_sections_delta_bytes": null,
        })
    );
    assert_eq!(json["compressed_deltas"][1]["delta_bytes"], 30);

    let records: Vec<Vec<String>> = compare_csv_records(&report)
        .into_iter()
        .filter(|record| record[compare_column::RECORD_TYPE] == "compressed-delta")
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0][compare_column::COMPRESSION_ALGORITHM], "gzip");
    assert_eq!(
        records[0][compare_column::BEFORE_COMPRESSED_BYTES],
        "209828"
    );
    assert_eq!(records[0][compare_column::AFTER_COMPRESSED_BYTES], "209710");
    assert_eq!(records[0][compare_column::COMPRESSED_DELTA_BYTES], "-118");
    assert_eq!(records[1][compare_column::COMPRESSED_DELTA_BYTES], "30");
}

#[test]
fn a_comparison_without_a_difference_in_compressed_size_says_so() {
    let report = comparison_of(&measured(vec![gzip(7)]), &measured(vec![gzip(7)]));
    assert!(
        rendered_compare_text(&report).contains("7 before, 7 after, +0 bytes (no change)"),
        "{}",
        rendered_compare_text(&report)
    );
}

#[test]
fn a_comparison_states_only_the_settings_measured_on_both_sides() {
    let report = comparison_of(
        &measured(vec![gzip(10), brotli(5)]),
        &measured(vec![gzip(12)]),
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["compressed_deltas"].as_array().unwrap().len(), 1);
    assert_eq!(json["compressed_deltas"][0]["algorithm"], "gzip");

    let mut other_level = gzip(12);
    other_level.parameters = "level 6".to_owned();
    let report = comparison_of(&measured(vec![gzip(10)]), &measured(vec![other_level]));
    assert_eq!(
        serde_json::to_value(&report).unwrap()["compressed_deltas"],
        serde_json::json!([])
    );
}

#[test]
fn a_comparison_without_a_measurement_states_no_compressed_size_anywhere() {
    let report = comparison_of(&measured(Vec::new()), &measured(Vec::new()));
    assert!(!rendered_compare_text(&report).contains("compressed bytes"));
    assert_eq!(
        serde_json::to_value(&report).unwrap()["compressed_deltas"],
        serde_json::json!([])
    );
    assert!(
        compare_csv_records(&report)
            .iter()
            .all(|record| record[compare_column::RECORD_TYPE] != "compressed-delta")
    );
}

#[test]
fn the_compression_columns_keep_their_positions_in_each_header() {
    for (header, names) in [
        (
            ARTIFACT_CSV_HEADER,
            [
                (column::COMPRESSION_ALGORITHM, "compression_algorithm"),
                (column::COMPRESSION_PARAMETERS, "compression_parameters"),
                (column::COMPRESSION_ENCODER, "compression_encoder"),
                (column::COMPRESSED_BYTES, "compressed_bytes"),
            ]
            .as_slice(),
        ),
        (
            COMPARE_CSV_HEADER,
            [
                (
                    compare_column::COMPRESSION_ALGORITHM,
                    "compression_algorithm",
                ),
                (
                    compare_column::COMPRESSION_PARAMETERS,
                    "compression_parameters",
                ),
                (compare_column::COMPRESSION_ENCODER, "compression_encoder"),
                (
                    compare_column::BEFORE_COMPRESSED_BYTES,
                    "before_compressed_bytes",
                ),
                (
                    compare_column::AFTER_COMPRESSED_BYTES,
                    "after_compressed_bytes",
                ),
                (
                    compare_column::COMPRESSED_DELTA_BYTES,
                    "compressed_delta_bytes",
                ),
            ]
            .as_slice(),
        ),
    ] {
        for (index, name) in names {
            assert_eq!(header[*index], *name);
        }
        let first = names[0].0;
        // Columns are only appended, so later quantities follow these.
        assert!(header.len() >= first + names.len());
    }
}

/// `measured` with the debug section total and each stripped length set.
fn stripped(mut artifact: ArtifactIr, debug: u64, without: &[u64]) -> ArtifactIr {
    artifact.debug_section_bytes = Some(debug);
    for (size, bytes) in artifact.compressed_sizes.iter_mut().zip(without) {
        size.without_debug_sections_bytes = Some(*bytes);
    }
    artifact
}

#[test]
fn an_analysis_states_the_debug_sections_and_the_stripped_sizes_in_text_json_and_csv() {
    let report = report_of(&stripped(
        measured(vec![gzip(209_710), brotli(180_001)]),
        40_000,
        &[190_000, 170_000],
    ));

    let text = rendered_text(&report, false);
    assert!(
        text.contains("\ndata segment bytes: 0\ndebug section bytes: 40000\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "\ncompressed bytes (gzip, level 9, flate2 (miniz_oxide)): 209710\ncompressed bytes without debug sections (gzip, level 9, flate2 (miniz_oxide)): 190000\ncompressed bytes (brotli, quality 11, window 22, brotli (rust)): 180001\ncompressed bytes without debug sections (brotli, quality 11, window 22, brotli (rust)): 170000\n"
        ),
        "{text}"
    );
    assert_eq!(text.matches(NOTE).count(), 1, "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["debug_section_bytes"], 40_000);
    assert_eq!(
        json["compressed_sizes"][0]["without_debug_sections_bytes"],
        190_000
    );
    assert_eq!(
        json["compressed_sizes"][1]["without_debug_sections_bytes"],
        170_000
    );

    let summary = artifact_csv_records_of(&report, "summary");
    assert_eq!(summary[0][column::DEBUG_SECTION_BYTES], "40000");
    let records = artifact_csv_records_of(&report, "compressed-size");
    assert_eq!(
        records[0][column::COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS],
        "190000"
    );
    assert_eq!(
        records[1][column::COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS],
        "170000"
    );
}

/// Nothing asked for and nothing recorded both leave the values out: no
/// line, `null` in JSON and an empty CSV field, never `unavailable`.
#[test]
fn an_analysis_without_those_values_states_them_nowhere() {
    let report = report_of(&measured(vec![gzip(209_710)]));

    let text = rendered_text(&report, false);
    assert!(!text.contains("debug section bytes"), "{text}");
    assert!(!text.contains("without debug sections"), "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert!(json["debug_section_bytes"].is_null(), "{json}");
    assert!(
        json["compressed_sizes"][0]["without_debug_sections_bytes"].is_null(),
        "{json}"
    );

    let summary = artifact_csv_records_of(&report, "summary");
    assert_eq!(summary[0][column::DEBUG_SECTION_BYTES], "");
    let records = artifact_csv_records_of(&report, "compressed-size");
    assert_eq!(
        records[0][column::COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS],
        ""
    );
}

#[test]
fn a_comparison_states_the_debug_section_and_stripped_differences_in_text_json_and_csv() {
    let report = comparison_of(
        &stripped(measured(vec![gzip(209_828)]), 2_071_580, &[180_000]),
        &stripped(measured(vec![gzip(209_710)]), 2_243_969, &[180_500]),
    );

    let text = rendered_compare_text(&report);
    assert!(
        text.contains(
            "\ndebug section bytes: 2071580 before, 2243969 after, +172389 bytes (larger)\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "\ncompressed bytes (gzip, level 9, flate2 (miniz_oxide)): 209828 before, 209710 after, -118 bytes (smaller)\ncompressed bytes without debug sections (gzip, level 9, flate2 (miniz_oxide)): 180000 before, 180500 after, +500 bytes (larger)\n"
        ),
        "{text}"
    );
    let data = text.find("data segment bytes:").unwrap();
    let debug = text.find("debug section bytes:").unwrap();
    let compressed = text.find("compressed bytes (").unwrap();
    assert!(data < debug && debug < compressed, "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["before"]["debug_section_bytes"], 2_071_580);
    assert_eq!(json["after"]["debug_section_bytes"], 2_243_969);
    assert_eq!(json["debug_section_delta_bytes"], 172_389);
    let delta = &json["compressed_deltas"][0];
    assert_eq!(delta["before_without_debug_sections_bytes"], 180_000);
    assert_eq!(delta["after_without_debug_sections_bytes"], 180_500);
    assert_eq!(delta["without_debug_sections_delta_bytes"], 500);

    let records = compare_csv_records(&report);
    for record in &records {
        assert_eq!(
            record[compare_column::BEFORE_DEBUG_SECTION_BYTES],
            "2071580"
        );
        assert_eq!(record[compare_column::AFTER_DEBUG_SECTION_BYTES], "2243969");
        assert_eq!(record[compare_column::DEBUG_SECTION_DELTA_BYTES], "172389");
    }
    let compressed: Vec<&Vec<String>> = records
        .iter()
        .filter(|record| record[compare_column::RECORD_TYPE] == "compressed-delta")
        .collect();
    assert_eq!(compressed.len(), 1);
    assert_eq!(
        compressed[0][compare_column::BEFORE_COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS],
        "180000"
    );
    assert_eq!(
        compressed[0][compare_column::AFTER_COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS],
        "180500"
    );
    assert_eq!(
        compressed[0][compare_column::COMPRESSED_WITHOUT_DEBUG_SECTIONS_DELTA_BYTES],
        "500"
    );
}

/// A side with no recorded value has no difference to state, so neither line
/// is written, the deltas are `null` and their CSV fields are empty.
#[test]
fn a_comparison_with_one_side_unrecorded_states_no_difference() {
    let report = comparison_of(
        &measured(vec![gzip(10)]),
        &stripped(measured(vec![gzip(12)]), 30, &[8]),
    );

    let text = rendered_compare_text(&report);
    assert!(!text.contains("debug section bytes"), "{text}");
    assert!(!text.contains("without debug sections"), "{text}");

    let json = serde_json::to_value(&report).unwrap();
    assert!(json["before"]["debug_section_bytes"].is_null(), "{json}");
    assert_eq!(json["after"]["debug_section_bytes"], 30);
    assert!(json["debug_section_delta_bytes"].is_null(), "{json}");
    let delta = &json["compressed_deltas"][0];
    assert!(delta["before_without_debug_sections_bytes"].is_null());
    assert_eq!(delta["after_without_debug_sections_bytes"], 8);
    assert!(delta["without_debug_sections_delta_bytes"].is_null());

    let records = compare_csv_records(&report);
    let summary = &records[0];
    assert_eq!(summary[compare_column::BEFORE_DEBUG_SECTION_BYTES], "");
    assert_eq!(summary[compare_column::AFTER_DEBUG_SECTION_BYTES], "30");
    assert_eq!(summary[compare_column::DEBUG_SECTION_DELTA_BYTES], "");
    let compressed = records
        .iter()
        .find(|record| record[compare_column::RECORD_TYPE] == "compressed-delta")
        .unwrap();
    assert_eq!(
        compressed[compare_column::COMPRESSED_WITHOUT_DEBUG_SECTIONS_DELTA_BYTES],
        ""
    );
}

/// The new columns are appended after every existing one, in the stated order.
#[test]
fn the_debug_section_columns_are_appended_to_each_header() {
    assert_eq!(
        &ARTIFACT_CSV_HEADER[column::DEBUG_SECTION_BYTES..],
        [
            "debug_section_bytes",
            "compressed_bytes_without_debug_sections"
        ]
    );
    assert_eq!(
        column::COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS,
        column::DEBUG_SECTION_BYTES + 1
    );
    assert_eq!(
        ARTIFACT_CSV_HEADER[column::DEBUG_SECTION_BYTES - 1],
        "dead_code_unavailable_reason"
    );
    assert_eq!(
        &COMPARE_CSV_HEADER[compare_column::BEFORE_DEBUG_SECTION_BYTES..],
        [
            "before_debug_section_bytes",
            "after_debug_section_bytes",
            "debug_section_delta_bytes",
            "before_compressed_bytes_without_debug_sections",
            "after_compressed_bytes_without_debug_sections",
            "compressed_without_debug_sections_delta_bytes",
        ]
    );
    assert_eq!(
        COMPARE_CSV_HEADER[compare_column::BEFORE_DEBUG_SECTION_BYTES - 1],
        "after_savings_confidence"
    );
    for (position, name) in [
        (
            compare_column::AFTER_DEBUG_SECTION_BYTES,
            "after_debug_section_bytes",
        ),
        (
            compare_column::DEBUG_SECTION_DELTA_BYTES,
            "debug_section_delta_bytes",
        ),
        (
            compare_column::BEFORE_COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS,
            "before_compressed_bytes_without_debug_sections",
        ),
        (
            compare_column::AFTER_COMPRESSED_BYTES_WITHOUT_DEBUG_SECTIONS,
            "after_compressed_bytes_without_debug_sections",
        ),
        (
            compare_column::COMPRESSED_WITHOUT_DEBUG_SECTIONS_DELTA_BYTES,
            "compressed_without_debug_sections_delta_bytes",
        ),
    ] {
        assert_eq!(COMPARE_CSV_HEADER[position], name);
    }
}
