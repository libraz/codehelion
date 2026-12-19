//! Comparison reports: symbol pairing, deltas, and comparison rendering.

use super::*;

#[test]
fn comparison_uses_fingerprint_for_additions_and_names_for_modifications() {
    let mut before = WasmBackend.parse(b"\0asm\x01\0\0\0").unwrap();
    before.symbols = vec![codehelion_artifact::ArtifactSymbol {
        fingerprint: codehelion_artifact::ArtifactFingerprint::from_content("test", b"before"),
        name: Some("same_name".to_owned()),
        exported: false,
        section: None,
        offset: 0,
        size: 1,
        size_inferred: false,
        code: vec![1],
        normalized: None,
        body_fingerprint: None,
        inline_stack: Vec::new(),
        content_fingerprint: None,
        identity_by_order: false,
    }];
    let mut after = before.clone();
    after.observed_bytes = 7;
    after.symbols[0].fingerprint =
        codehelion_artifact::ArtifactFingerprint::from_content("test", b"after");
    let mut report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &before,
        None,
        std::path::Path::new("after.wasm"),
        &after,
        None,
    );
    assert_eq!(report.symbol_changes.added, 1);
    assert_eq!(report.symbol_changes.removed, 1);
    assert_eq!(report.symbol_changes.modified_named_symbols, 1);
    assert_eq!(
        report.observed_size_reduction_bytes,
        ObservedSizeReductionBytes(1)
    );
    assert_eq!(report.symbol_deltas.len(), 2);
    assert!(report.duplicate_group_deltas.is_empty());
    assert!(
        report
            .symbol_deltas
            .iter()
            .any(|delta| delta.kind == "added" && delta.size_delta_bytes == 1)
    );
    assert!(
        report
            .symbol_deltas
            .iter()
            .any(|delta| delta.kind == "removed" && delta.size_delta_bytes == -1)
    );
    report.calibration = Some(CalibrationReport {
        source_run: 7,
        clone_group_fingerprint: "ab".repeat(16),
        estimated_refactor_savings_bytes: EstimatedRefactorSavingsBytes(-2),
        verified_savings_bytes: VerifiedSavingsBytes(1),
        absolute_error_bytes: 3,
        relative_error: Some(3.0),
        artifact_analysis_id: 11,
        matching_analyses: 1,
        already_recorded: false,
    });
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["calibration"]["absolute_error_bytes"], 3);
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-comparison-report-v3.schema.json",
        ARTIFACT_COMPARISON_REPORT_JSON_SCHEMA,
        &json,
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("calibration: scan 7")
    );
    assert_comparison_csv_has_fixed_records(&report);
}

/// Inserting a function moves every later function index and every call
/// immediate that names one, and neither belongs to a symbol's identity.
///
/// Both modules go through the parser, so the index assignment under test is
/// the one the parser performs. The assertions name the symbols that did not
/// change rather than the size of the shift, so the property holds however far
/// the insertion moved them and however many callers it rewrote.
#[test]
fn an_inserted_function_leaves_the_other_symbols_identity_alone() {
    let before = WasmBackend.parse(CODE_MODULE).unwrap();
    let after = WasmBackend
        .parse(CODE_MODULE_WITH_INSERTED_FUNCTION)
        .unwrap();

    let named = |artifact: &ArtifactIr, wanted: &str| {
        artifact
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(wanted))
            .cloned()
            .unwrap_or_else(|| unreachable!("{wanted} is one of the fixture's functions"))
    };

    // The variant has to actually move the pre-existing functions, or the
    // property below would hold for a reason this test does not establish.
    assert_eq!(after.symbols.len(), before.symbols.len() + 1);
    assert_ne!(
        named(&before, "foo").code,
        named(&after, "foo").code,
        "the insertion must rewrite the call immediate in foo"
    );
    assert_ne!(
        named(&before, "bar").offset,
        named(&after, "bar").offset,
        "the insertion must move bar within the code section"
    );

    for function in ["foo", "bar"] {
        assert_eq!(
            named(&before, function).fingerprint,
            named(&after, function).fingerprint,
            "{function} lost its identity to an index shift"
        );
        // The identity that tells two builds of one symbol apart has to be as
        // index-free as the one that pairs them, or a comparison reports every
        // caller of a shifted function as changed.
        assert_eq!(
            named(&before, function).body_fingerprint,
            named(&after, function).body_fingerprint,
            "{function} lost its body identity to an index shift"
        );
        assert!(named(&after, function).body_fingerprint.is_some());
    }

    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &before,
        None,
        std::path::Path::new("after.wasm"),
        &after,
        None,
    );
    assert_eq!(
        report
            .symbol_deltas
            .iter()
            .map(|delta| (delta.kind, delta.name.as_deref()))
            .collect::<Vec<_>>(),
        vec![("added", Some("mid"))]
    );
    assert_eq!(report.symbol_changes.added, 1);
    assert_eq!(report.symbol_changes.removed, 0);
    assert_eq!(report.symbol_changes.modified_named_symbols, 0);
}

/// A module with two named functions, each body supplied whole including its
/// local declarations.
///
/// The module is assembled here rather than written out as bytes so that two
/// builds of it can differ in one instruction and in nothing else.
fn two_named_function_module(bodies: [&[u8]; 2]) -> Vec<u8> {
    let mut module = vec![
        0, 97, 115, 109, 1, 0, 0, 0, // magic and version
        1, 4, 1, 0x60, 0, 0, // one type: [] -> []
        3, 3, 2, 0, 0, // two functions of that type
    ];
    let mut code = vec![2];
    for body in bodies {
        code.push(u8::try_from(body.len()).expect("fixture body fits one byte"));
        code.extend(body);
    }
    module.push(10);
    module.push(u8::try_from(code.len()).expect("fixture code section fits one byte"));
    module.extend(code);
    // A `name` custom section calling function 0 `narrowed` and function 1
    // `retuned`, so both changes below belong to a name a reader can act on.
    let mut names = vec![2, 0, 8];
    names.extend(b"narrowed");
    names.extend([1, 7]);
    names.extend(b"retuned");
    let mut custom = vec![4, b'n', b'a', b'm', b'e', 1];
    custom.push(u8::try_from(names.len()).expect("fixture name subsection fits one byte"));
    custom.extend(names);
    module.push(0);
    module.push(u8::try_from(custom.len()).expect("fixture custom section fits one byte"));
    module.extend(custom);
    module
}

/// A module of `[] -> []` functions with the given names and whole bodies
/// (local declarations included).
fn named_function_module(functions: &[(&str, &[u8])]) -> Vec<u8> {
    fn section(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![id];
        bytes.push(u8::try_from(payload.len()).expect("fixture section fits one byte"));
        bytes.extend(payload);
        bytes
    }
    let count = u8::try_from(functions.len()).expect("fixture function count is small");
    let mut declared = vec![count];
    declared.resize(functions.len() + 1, 0);
    let mut code = vec![count];
    let mut names = vec![count];
    for (index, (name, body)) in (0_u8..).zip(functions) {
        code.push(u8::try_from(body.len()).expect("fixture body is short"));
        code.extend(*body);
        names.push(index);
        names.push(u8::try_from(name.len()).expect("fixture name is short"));
        names.extend(name.as_bytes());
    }
    let mut custom = vec![4, b'n', b'a', b'm', b'e', 1];
    custom.push(u8::try_from(names.len()).expect("fixture names are short"));
    custom.extend(names);
    let mut module = vec![0, 97, 115, 109, 1, 0, 0, 0];
    module.extend(section(1, &[1, 0x60, 0, 0]));
    module.extend(section(3, &declared));
    module.extend(section(10, &code));
    module.extend(section(0, &custom));
    module
}

fn compare_modules(before: &ArtifactIr, after: &ArtifactIr) -> ArtifactComparisonReport {
    ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        before,
        None,
        std::path::Path::new("after.wasm"),
        after,
        None,
    )
}

/// Copies of one function are told apart by their callers, so a build that
/// rewires which copy is called gives them different fingerprints without
/// changing a byte of any symbol's content. Pairing by content identity must
/// report nothing for it.
#[test]
fn reordered_copies_compare_without_symbol_changes() {
    const COPY: &[u8] = &[0, 0x01, 0x0b];
    // Call immediates normalize away, so both callers keep their identity.
    let call = |target: u8| [0, 0x10, target, 0x0b];
    let before = named_function_module(&[
        ("first", &call(2)),
        ("second", &call(3)),
        ("dup", COPY),
        ("dup", COPY),
    ]);
    let after = named_function_module(&[
        ("first", &call(2)),
        ("second", &call(2)),
        ("dup", COPY),
        ("dup", COPY),
    ]);
    let before = WasmBackend.parse(&before).unwrap();
    let after = WasmBackend.parse(&after).unwrap();

    let copy_fingerprints = |artifact: &ArtifactIr| {
        let mut found: Vec<_> = artifact
            .symbols
            .iter()
            .filter(|symbol| symbol.content_fingerprint.is_some())
            .map(|symbol| symbol.fingerprint)
            .collect();
        found.sort();
        found
    };
    assert_eq!(copy_fingerprints(&before).len(), 2);
    assert_ne!(
        copy_fingerprints(&before),
        copy_fingerprints(&after),
        "the rewiring must change the copies' fingerprints"
    );

    let report = compare_modules(&before, &after);
    assert!(
        report.symbol_deltas.is_empty(),
        "{:#?}",
        report.symbol_deltas
    );
    assert_eq!(report.symbol_changes.added, 0);
    assert_eq!(report.symbol_changes.removed, 0);
    assert_eq!(report.symbol_changes.modified_named_symbols, 0);
}

#[test]
fn removing_one_copy_reports_one_removal_under_the_content_fingerprint() {
    const COPY: &[u8] = &[0, 0x01, 0x0b];
    let before = WasmBackend
        .parse(&named_function_module(&[
            ("dup", COPY),
            ("dup", COPY),
            ("dup", COPY),
        ]))
        .unwrap();
    let after = WasmBackend
        .parse(&named_function_module(&[("dup", COPY), ("dup", COPY)]))
        .unwrap();
    let content = before.symbols[0].content_identity().to_hex();

    let report = compare_modules(&before, &after);
    assert_eq!(
        report
            .symbol_deltas
            .iter()
            .map(|delta| (
                delta.kind,
                delta.name.as_deref(),
                delta.fingerprint.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![("removed", Some("dup"), content.as_str())]
    );
}

/// Normalization drops immediates on purpose, so a build that only rewrote a
/// constant leaves both functions under the identity they already had. That is
/// the characteristic effect of an optimizing build, and a comparison that
/// pairs on identity alone reports it as no difference at all.
///
/// Both modules go through the parser, so what is compared is what the backend
/// establishes rather than a pair of symbols written to agree.
#[test]
fn a_changed_immediate_is_reported_even_though_it_normalizes_away() {
    // narrowed: i32.const 1000000 becomes i32.const 0, which is two bytes
    // shorter. retuned: i32.const 1 becomes i32.const 2, same width.
    let before = WasmBackend
        .parse(&two_named_function_module([
            &[0, 0x41, 0xc0, 0x84, 0x3d, 0x1a, 0x0b],
            &[0, 0x41, 0x01, 0x1a, 0x0b],
        ]))
        .unwrap();
    let after = WasmBackend
        .parse(&two_named_function_module([
            &[0, 0x41, 0x00, 0x1a, 0x0b],
            &[0, 0x41, 0x02, 0x1a, 0x0b],
        ]))
        .unwrap();

    let named = |artifact: &ArtifactIr, wanted: &str| {
        artifact
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(wanted))
            .cloned()
            .unwrap_or_else(|| unreachable!("{wanted} is one of the fixture's functions"))
    };
    // The fixture is only about immediates if normalization really erased the
    // difference, which is what makes the identities equal on both sides.
    for function in ["narrowed", "retuned"] {
        assert_eq!(
            named(&before, function).fingerprint,
            named(&after, function).fingerprint,
            "{function} must normalize to the identity it already had"
        );
        assert_ne!(
            named(&before, function).body_fingerprint,
            named(&after, function).body_fingerprint,
            "{function} must differ in the bytes normalization dropped"
        );
    }
    assert_eq!(named(&before, "narrowed").size, 7);
    assert_eq!(named(&after, "narrowed").size, 5);
    assert_eq!(
        named(&before, "retuned").size,
        named(&after, "retuned").size
    );

    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &before,
        None,
        std::path::Path::new("after.wasm"),
        &after,
        None,
    );

    assert_eq!(
        report
            .symbol_deltas
            .iter()
            .map(|delta| (delta.kind, delta.name.as_deref(), delta.size_delta_bytes))
            .collect::<Vec<_>>(),
        vec![
            ("resized", Some("narrowed"), -2),
            ("modified", Some("retuned"), 0),
        ]
    );
    assert_eq!(report.symbol_changes.modified_named_symbols, 2);
    assert_eq!(report.symbol_changes.added, 0);
    assert_eq!(report.symbol_changes.removed, 0);

    let json = serde_json::to_value(&report).unwrap();
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-comparison-report-v3.schema.json",
        ARTIFACT_COMPARISON_REPORT_JSON_SCHEMA,
        &json,
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("resized narrowed"), "{text}");
    assert!(text.contains("-2 bytes"), "{text}");
    assert!(text.contains("modified retuned"), "{text}");

    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    let csv = String::from_utf8(csv).unwrap();
    assert!(
        csv.lines()
            .any(|row| row.starts_with("symbol-delta,") && row.contains(",resized,")),
        "{csv}"
    );
    assert!(
        csv.lines()
            .any(|row| row.starts_with("symbol-delta,") && row.contains(",modified,")),
        "{csv}"
    );
}

/// A native symbol carries no body identity, so its retained code bytes are
/// what tells two builds of it apart.
#[test]
fn a_same_size_native_edit_is_reported_when_the_symbol_has_no_body_identity() {
    let mut before = WasmBackend.parse(b"\0asm\x01\0\0\0").unwrap();
    before.symbols = vec![codehelion_artifact::ArtifactSymbol {
        fingerprint: codehelion_artifact::ArtifactFingerprint::from_content("test", b"function"),
        name: Some("retuned".to_owned()),
        exported: false,
        section: None,
        offset: 0,
        size: 5,
        size_inferred: false,
        code: vec![0xb8, 1, 0, 0, 0],
        normalized: None,
        body_fingerprint: None,
        inline_stack: Vec::new(),
        content_fingerprint: None,
        identity_by_order: false,
    }];
    let mut after = before.clone();
    after.symbols[0].code = vec![0xb8, 2, 0, 0, 0];
    let unchanged = before.clone();

    let report = |left: &ArtifactIr, right: &ArtifactIr| {
        ArtifactComparisonReport::new(
            std::path::Path::new("before.o"),
            left,
            None,
            std::path::Path::new("after.o"),
            right,
            None,
        )
    };
    let edited = report(&before, &after);
    assert_eq!(
        edited
            .symbol_deltas
            .iter()
            .map(|delta| (delta.kind, delta.name.as_deref(), delta.size_delta_bytes))
            .collect::<Vec<_>>(),
        vec![("modified", Some("retuned"), 0)]
    );
    assert_eq!(edited.symbol_changes.modified_named_symbols, 1);

    let same = report(&before, &unchanged);
    assert!(same.symbol_deltas.is_empty());
    assert_eq!(same.symbol_changes.modified_named_symbols, 0);
}

#[test]
fn comparison_reports_individual_duplicate_group_changes() {
    let mut before = WasmBackend.parse(b"\0asm\x01\0\0\0").unwrap();
    before.symbols = [10_u64, 20]
        .into_iter()
        .map(|offset| codehelion_artifact::ArtifactSymbol {
            fingerprint: codehelion_artifact::ArtifactFingerprint::from_content(
                "symbol",
                &offset.to_le_bytes(),
            ),
            name: None,
            exported: false,
            section: None,
            offset,
            size: 2,
            size_inferred: false,
            code: vec![1, 2],
            normalized: None,
            body_fingerprint: None,
            inline_stack: Vec::new(),
            content_fingerprint: None,
            identity_by_order: false,
        })
        .collect();
    let mut after = before.clone();
    after.symbols.pop();
    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &before,
        None,
        std::path::Path::new("after.wasm"),
        &after,
        None,
    );
    assert!(report.duplicate_group_deltas.iter().any(|delta| {
        delta.kind == "exact" && delta.duplicated_bytes_delta == -2 && delta.members_delta == -2
    }));
    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    assert!(
        String::from_utf8(csv)
            .unwrap()
            .contains("duplicate-group-delta,")
    );
}

#[test]
fn comparison_text_folds_every_symbol_change_that_carries_no_name() {
    let report = symbol_comparison(
        vec![
            comparison_symbol(None, b"first", 4),
            comparison_symbol(None, b"second", 8),
        ],
        Vec::new(),
    );
    assert_eq!(report.symbol_deltas.len(), 2);

    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(
        text.contains("note: 2 of 2 recorded symbol changes have no name"),
        "{text}"
    );
    assert!(text.contains("cannot be paired"), "{text}");
    assert!(text.contains("keep their symbol names"), "{text}");
    assert!(!text.contains("<unnamed>"), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("recorded symbol changes have no name"))
            .count(),
        1,
        "{text}"
    );
}

#[test]
fn comparison_text_lists_named_symbol_changes_and_folds_only_the_rest() {
    let report = symbol_comparison(
        vec![
            comparison_symbol(Some("named_symbol"), b"first", 4),
            comparison_symbol(None, b"second", 8),
            comparison_symbol(None, b"third", 16),
        ],
        Vec::new(),
    );
    assert_eq!(report.symbol_deltas.len(), 3);

    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("removed named_symbol"), "{text}");
    assert!(
        text.contains("note: 2 of 3 recorded symbol changes have no name"),
        "{text}"
    );
    assert!(!text.contains("<unnamed>"), "{text}");
}

#[test]
fn comparison_json_keeps_the_symbol_changes_the_text_folded() {
    let report = symbol_comparison(
        vec![
            comparison_symbol(Some("named_symbol"), b"first", 4),
            comparison_symbol(None, b"second", 8),
            comparison_symbol(None, b"third", 16),
        ],
        Vec::new(),
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("recorded symbol changes have no name")
    );

    let json = serde_json::to_value(&report).unwrap();
    let deltas = json["symbol_deltas"].as_array().unwrap();
    assert_eq!(deltas.len(), 3);
    assert_eq!(
        deltas
            .iter()
            .filter(|delta| delta["name"].is_null())
            .count(),
        2
    );
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-comparison-report-v3.schema.json",
        ARTIFACT_COMPARISON_REPORT_JSON_SCHEMA,
        &json,
    );

    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    let csv = String::from_utf8(csv).unwrap();
    assert_eq!(
        csv.lines()
            .filter(|row| row.starts_with("symbol-delta,"))
            .count(),
        3,
        "{csv}"
    );
}

#[test]
fn comparison_text_states_which_direction_each_byte_difference_moved() {
    let report = symbol_comparison(vec![comparison_symbol(None, b"only", 4)], Vec::new());
    assert_eq!(
        report.observed_size_reduction_bytes,
        ObservedSizeReductionBytes(32)
    );

    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(
        text.contains("observed size: -32 bytes (smaller)"),
        "{text}"
    );
    assert!(
        text.contains("duplicated code: +0 bytes (no change)"),
        "{text}"
    );
    for line in text.lines() {
        assert!(
            !(line.starts_with("observed_size_reduction_bytes")
                || line.starts_with("duplicated_code_delta_bytes")),
            "{text}"
        );
    }
}

#[test]
fn comparison_text_reads_a_grown_artifact_as_larger() {
    let mut report = symbol_comparison(Vec::new(), Vec::new());
    report.observed_size_reduction_bytes = ObservedSizeReductionBytes(-16);
    report.duplicated_code_delta_bytes = 24;
    report.duplicated_data_delta_bytes = Some(-8);

    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("observed size: +16 bytes (larger)"), "{text}");
    assert!(
        text.contains("duplicated code: +24 bytes (more duplicated)"),
        "{text}"
    );
    assert!(
        text.contains("duplicated data: -8 bytes (less duplicated)"),
        "{text}"
    );
}

#[test]
fn comparison_warns_when_build_variant_evidence_differs() {
    let artifact = WasmBackend.parse(b"\0asm\x01\0\0\0").unwrap();
    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &artifact,
        Some(ComparisonBuildVariant {
            manifest_path: "debug.json".to_owned(),
            fingerprint: "before".to_owned(),
        }),
        std::path::Path::new("after.wasm"),
        &artifact,
        Some(ComparisonBuildVariant {
            manifest_path: "release.json".to_owned(),
            fingerprint: "after".to_owned(),
        }),
    );
    assert_eq!(
        report.build_variant_warning.as_deref(),
        Some("build variants differ; size and symbol changes may reflect build-condition changes")
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("build variant warning: build variants differ")
    );
    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    assert!(
        String::from_utf8(csv)
            .unwrap()
            .contains("build-variant-warning")
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["before"]["build_variant"]["manifest_path"],
        "debug.json"
    );
}

#[test]
fn comparison_warns_when_neither_build_variant_is_supplied() {
    let artifact = WasmBackend.parse(b"\0asm\x01\0\0\0").unwrap();
    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.wasm"),
        &artifact,
        None,
        std::path::Path::new("after.wasm"),
        &artifact,
        None,
    );
    assert_eq!(
        report.build_variant_warning.as_deref(),
        Some("no build variants were supplied; build-condition differences cannot be assessed")
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("build variant warning: no build variants were supplied")
    );
    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    assert!(
        String::from_utf8(csv)
            .unwrap()
            .contains("build-variant-warning")
    );
    let json = serde_json::to_value(&report).unwrap();
    assert!(
        json["build_variant_warning"]
            .as_str()
            .is_some_and(|warning| warning.contains("no build variants"))
    );
}

/// The first question a size difference raises is whether code or data grew,
/// and a comparison holds both artifacts already.
#[test]
fn a_comparison_attributes_its_difference_to_code_or_data() {
    let mut before = resolved_call_graph_artifact();
    before.sections[0].size = 48;
    let mut after = before.clone();
    after.sections[0].size = 32;
    after.data_segments[0].bytes = b"0123456789abcdefghij".to_vec();
    let report = ArtifactComparisonReport::new(
        FilePath::new("before.wasm"),
        &before,
        None,
        FilePath::new("after.wasm"),
        &after,
        None,
    );

    assert_eq!(report.before.code_section_bytes, 48);
    assert_eq!(report.after.code_section_bytes, 32);
    assert_eq!(report.code_section_delta_bytes, -16);
    assert_eq!(report.before.data_segment_bytes, 16);
    assert_eq!(report.after.data_segment_bytes, 20);
    assert_eq!(report.data_segment_delta_bytes, 4);

    let text = rendered_compare_text(&report);
    assert!(
        text.contains("code section bytes: 48 before, 32 after, -16 bytes (smaller)"),
        "{text}"
    );
    assert!(
        text.contains("data segment bytes: 16 before, 20 after, +4 bytes (larger)"),
        "{text}"
    );

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["before"]["code_section_bytes"], 48);
    assert_eq!(json["after"]["data_segment_bytes"], 20);
    assert_eq!(json["code_section_delta_bytes"], -16);
    assert_eq!(json["data_segment_delta_bytes"], 4);

    let summary = compare_csv_records(&report)
        .into_iter()
        .find(|record| record[compare_column::RECORD_TYPE] == "summary")
        .expect("one summary record");
    assert_eq!(summary[compare_column::BEFORE_CODE_SECTION_BYTES], "48");
    assert_eq!(summary[compare_column::AFTER_CODE_SECTION_BYTES], "32");
    assert_eq!(summary[compare_column::CODE_SECTION_DELTA_BYTES], "-16");
    assert_eq!(summary[compare_column::BEFORE_DATA_SEGMENT_BYTES], "16");
    assert_eq!(summary[compare_column::AFTER_DATA_SEGMENT_BYTES], "20");
    assert_eq!(summary[compare_column::DATA_SEGMENT_DELTA_BYTES], "4");
}

/// A measurement names the saved analysis it was taken against, and says when
/// it refreshed a measurement that was already on file. Re-measuring is the
/// first thing anyone does when a number looks wrong, and a report that keeps
/// silent about which of several analyses it used cannot be reproduced.
#[test]
fn a_calibration_names_the_analysis_it_used_and_whether_it_was_already_recorded() {
    let artifact = resolved_call_graph_artifact();
    let mut report = ArtifactComparisonReport::new(
        FilePath::new("before.wasm"),
        &artifact,
        None,
        FilePath::new("after.wasm"),
        &artifact,
        None,
    );
    report.calibration = Some(CalibrationReport {
        source_run: 7,
        clone_group_fingerprint: fingerprint_hex([7; 16]),
        estimated_refactor_savings_bytes: EstimatedRefactorSavingsBytes(4),
        verified_savings_bytes: VerifiedSavingsBytes(6),
        absolute_error_bytes: 2,
        relative_error: Some(0.5),
        artifact_analysis_id: 12,
        matching_analyses: 2,
        already_recorded: true,
    });

    let text = rendered_compare_text(&report);
    assert!(
        text.contains("measured against analysis 12 of 2 matching, already recorded"),
        "{text}"
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["calibration"]["artifact_analysis_id"], 12);
    assert_eq!(json["calibration"]["matching_analyses"], 2);
    assert_eq!(json["calibration"]["already_recorded"], true);
    let record = compare_csv_records(&report)
        .into_iter()
        .find(|record| record[compare_column::RECORD_TYPE] == "calibration")
        .expect("one calibration record");
    assert_eq!(record[compare_column::ARTIFACT_ANALYSIS_ID], "12");
    assert_eq!(record[compare_column::MATCHING_ANALYSES], "2");
    assert_eq!(
        record[compare_column::CALIBRATION_RECORD],
        "already recorded"
    );
}

/// The class split of the code delta is one line, followed by each owner that
/// moved and by what lies outside every symbol.
#[test]
fn comparison_text_splits_the_code_delta_by_owner_class() {
    let report = symbol_comparison(
        vec![comparison_symbol(Some("my::f"), b"first", 4)],
        vec![comparison_symbol(Some("strtof"), b"second", 6)],
    );
    let text = rendered_compare_text(&report);
    assert!(
        text.contains(
            "ownership delta: own +0 bytes, toolchain +6 bytes, other -4 bytes, unnamed +0 bytes"
        ),
        "{text}"
    );
    assert!(text.contains("  c-std (toolchain): +6 bytes"), "{text}");
    assert!(text.contains("  my (other): -4 bytes"), "{text}");
    assert!(text.contains("  outside symbols: -2 bytes"), "{text}");
}

/// Published schema versions continue to describe reports written by that release.
///
/// The documents are what `codehelion 0.7.0`, the last release writing v2,
/// printed for a Mach-O object holding two identical functions and for its
/// comparison with the same object holding one of them.
#[test]
fn published_comparison_schema_keeps_accepting_legacy_reports() {
    const LEGACY_SCHEMA: &str =
        include_str!("../../../../schema/artifact-comparison-report-v2.schema.json");
    let recorded: serde_json::Value =
        serde_json::from_str(include_str!("recorded-v2/artifact-comparison-report.json")).unwrap();
    assert_eq!(recorded["schema_version"], "artifact-comparison-report-v2");
    assert_eq!(recorded["symbol_deltas"].as_array().unwrap().len(), 1);
    assert_eq!(
        recorded["duplicate_group_deltas"].as_array().unwrap().len(),
        1
    );
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-comparison-report-v2.schema.json",
        LEGACY_SCHEMA,
        &recorded,
    );
}

#[test]
fn published_artifact_schema_keeps_accepting_legacy_reports() {
    let path =
        FilePath::new(env!("CARGO_MANIFEST_DIR")).join("schema/artifact-report-v2.schema.json");
    let schema = fs::read_to_string(path).expect("published artifact v2 schema remains shipped");
    let recorded: serde_json::Value =
        serde_json::from_str(include_str!("recorded-v2/artifact-report.json")).unwrap();
    assert_eq!(recorded["schema_version"], "artifact-report-v2");
    assert_eq!(recorded["symbols"].as_array().unwrap().len(), 2);
    assert_eq!(
        recorded["duplicate_groups"]["exact"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-report-v2.schema.json",
        &schema,
        &recorded,
    );
}

#[test]
fn an_archive_comparison_excludes_unchanged_sibling_functions() {
    fn archive(changed: &[u8]) -> ArtifactIr {
        let module = named_function_module(&[("keep", &[0, 0x01, 0x0b]), ("changed", changed)]);
        let mut bytes = b"!<arch>\n".to_vec();
        bytes.extend(
            format!(
                "{:<16}0           0     0     100644  {:<10}`\n",
                "module.wasm/",
                module.len()
            )
            .as_bytes(),
        );
        bytes.extend(&module);
        if !module.len().is_multiple_of(2) {
            bytes.push(b'\n');
        }
        codehelion_artifact::archive::ArchiveBackend
            .parse(&bytes)
            .unwrap()
    }
    let before = archive(&[0, 0x01, 0x0b]);
    let after = archive(&[0, 0x00, 0x0b]);
    let report = compare_modules(&before, &after);
    assert!(!report.symbol_deltas.is_empty());
    assert!(
        report
            .symbol_deltas
            .iter()
            .all(|delta| delta.name.as_deref() == Some("changed"))
    );
    assert_eq!(report.symbol_changes.added, 1);
    assert_eq!(report.symbol_changes.removed, 1);
    assert_eq!(report.symbol_changes.modified_named_symbols, 1);
}

/// A thin artifact of `format` built for `architecture`.
fn built_for(format: BinaryFormat, bytes: &[u8], architecture: &str) -> ArtifactIr {
    let mut artifact = ArtifactIr::empty(format, bytes);
    artifact.architecture = Some(architecture.to_owned());
    artifact
}

#[test]
fn comparison_states_differing_architectures_in_every_rendering() {
    let statement = "the artifact architectures differ (before x86_64, after aarch64)";
    let report = ArtifactComparisonReport::new(
        std::path::Path::new("before.so"),
        &built_for(BinaryFormat::Elf, b"before", "x86_64"),
        None,
        std::path::Path::new("after.so"),
        &built_for(BinaryFormat::Elf, b"after", "aarch64"),
        None,
    );
    let mut text = Vec::new();
    render_compare_text(&report, false, &mut text).unwrap();
    assert!(String::from_utf8(text).unwrap().contains(statement));
    let mut csv = Vec::new();
    render_compare_csv(&report, &mut csv).unwrap();
    assert!(String::from_utf8(csv).unwrap().contains(statement));
    let json = serde_json::to_value(&report).unwrap();
    assert!(
        json["assumptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|assumption| assumption.as_str().unwrap().starts_with(statement)),
        "{json}"
    );

    let same = ArtifactComparisonReport::new(
        std::path::Path::new("before.so"),
        &built_for(BinaryFormat::Elf, b"before", "x86_64"),
        None,
        std::path::Path::new("after.so"),
        &built_for(BinaryFormat::Elf, b"after", "x86_64"),
        None,
    );
    assert!(
        !same
            .assumptions
            .iter()
            .any(|assumption| assumption.contains("architectures differ"))
    );
}

/// The statement about a changed identity has to describe the rows the
/// comparison actually wrote for it.
#[test]
fn a_changed_identity_is_described_as_the_removal_and_addition_it_is_listed_as() {
    let report = symbol_comparison(
        vec![comparison_symbol(Some("same_name"), b"before", 4)],
        vec![comparison_symbol(Some("same_name"), b"after", 4)],
    );
    let mut kinds: Vec<_> = report
        .symbol_deltas
        .iter()
        .map(|delta| delta.kind)
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, [symbol_change::ADDED, symbol_change::REMOVED]);
    assert_eq!(report.symbol_changes.modified_named_symbols, 1);
    assert!(
        report
            .assumptions
            .iter()
            .any(|assumption| assumption == SYMBOL_IDENTITY_CHANGED)
    );
    assert!(SYMBOL_IDENTITY_CHANGED.contains("one removed and one added symbol"));
}

/// One symbol of a pairing fixture: its name, the seed its identity follows,
/// and its size. The same seed and size on both sides is the same bytes.
type PairingEntry = (Option<&'static str>, &'static str, u64);

/// One before/after arrangement of symbols and what a comparison of it says.
struct PairingRow {
    label: &'static str,
    before: Vec<PairingEntry>,
    after: Vec<PairingEntry>,
    /// Entries in `symbol_deltas`.
    deltas: usize,
    /// Whether the removed and the added delta name each other.
    paired: bool,
}

fn pairing_comparison(before: &[PairingEntry], after: &[PairingEntry]) -> ArtifactComparisonReport {
    let symbols = |entries: &[PairingEntry]| {
        entries
            .iter()
            .map(|(name, seed, size)| comparison_symbol(*name, seed.as_bytes(), *size))
            .collect::<Vec<_>>()
    };
    symbol_comparison(symbols(before), symbols(after))
}

/// Every arrangement the pairing rule is checked against.
fn pairing_rows() -> Vec<PairingRow> {
    const N: Option<&str> = Some("n");
    vec![
        PairingRow {
            label: "P1 one matched",
            before: vec![(N, "m", 4)],
            after: vec![(N, "m", 4)],
            deltas: 0,
            paired: false,
        },
        PairingRow {
            label: "P2 two and two, one removed and one added",
            before: vec![(N, "r", 8), (N, "m1", 4)],
            after: vec![(N, "m1", 4), (N, "m2", 4)],
            deltas: 2,
            paired: false,
        },
        PairingRow {
            label: "P3 two before, one removed",
            before: vec![(N, "m1", 4), (N, "r", 8)],
            after: vec![(N, "m1", 4)],
            deltas: 1,
            paired: false,
        },
        PairingRow {
            label: "P4 unnamed removed and added",
            before: vec![(None, "r", 8)],
            after: vec![(None, "a", 4)],
            deltas: 2,
            paired: false,
        },
        PairingRow {
            label: "P5 unnamed matched",
            before: vec![(None, "m", 4)],
            after: vec![(None, "m", 4)],
            deltas: 0,
            paired: false,
        },
        PairingRow {
            label: "P6 two matched",
            before: vec![(N, "m1", 4), (N, "m2", 4)],
            after: vec![(N, "m1", 4), (N, "m2", 4)],
            deltas: 0,
            paired: false,
        },
        PairingRow {
            label: "P7 two and two, one matched and one added",
            before: vec![(N, "m1", 4), (N, "m2", 4)],
            after: vec![(N, "m1", 4), (N, "a", 4)],
            deltas: 2,
            paired: false,
        },
        PairingRow {
            label: "P8 one before, two after",
            before: vec![(N, "m1", 4)],
            after: vec![(N, "m1", 4), (N, "a", 4)],
            deltas: 1,
            paired: false,
        },
        PairingRow {
            label: "S1 one removed, one added",
            before: vec![(N, "r", 8)],
            after: vec![(N, "a", 4)],
            deltas: 2,
            paired: true,
        },
        PairingRow {
            label: "S2 name repeated before",
            before: vec![(N, "r1", 8), (N, "r2", 6)],
            after: vec![(N, "a", 4)],
            deltas: 3,
            paired: false,
        },
        PairingRow {
            label: "S3 name repeated after",
            before: vec![(N, "r", 8)],
            after: vec![(N, "a1", 4), (N, "a2", 6)],
            deltas: 3,
            paired: false,
        },
    ]
}

/// A removed and an added symbol name each other only when their name belongs
/// to one symbol on each side and to one removed and one added entry; every
/// other arrangement leaves `counterpart_fingerprint` null and the text
/// listing one line per entry.
#[test]
fn counterpart_pairs_table() {
    for row in &pairing_rows() {
        assert_pairing(row.label, &pairing_comparison(&row.before, &row.after), row);
    }

    // R1: one content group where `n` is resized against `m` and the other
    // `n` is removed. Both sides hold one `n`, but no `n` was added.
    let shared = codehelion_artifact::ArtifactFingerprint::from_content("content", b"shared");
    let in_group = |name: &str, seed: &[u8], size: u64| {
        let mut symbol = comparison_symbol(Some(name), seed, size);
        symbol.content_fingerprint = Some(shared);
        symbol
    };
    let report = symbol_comparison(
        vec![in_group("m", b"m", 3), in_group("n", b"n", 5)],
        vec![in_group("n", b"n-after", 4)],
    );
    let kinds: Vec<_> = report
        .symbol_deltas
        .iter()
        .map(|delta| delta.kind)
        .collect();
    assert_eq!(kinds.len(), 2, "{kinds:?}");
    assert!(
        kinds.contains(&"resized") && kinds.contains(&"removed"),
        "{kinds:?}"
    );
    assert_pairing(
        "R1 resized and removed with one name",
        &report,
        &PairingRow {
            label: "R1",
            before: Vec::new(),
            after: Vec::new(),
            deltas: 2,
            paired: false,
        },
    );
}

/// Check one comparison against the pairing its row expects, in JSON, CSV and
/// text.
fn assert_pairing(label: &str, report: &ArtifactComparisonReport, row: &PairingRow) {
    let json = serde_json::to_value(report).unwrap();
    assert_valid_schema(
        "https://github.com/libraz/codehelion/blob/main/crates/codehelion-cli/schema/artifact-comparison-report-v3.schema.json",
        ARTIFACT_COMPARISON_REPORT_JSON_SCHEMA,
        &json,
    );
    let deltas = json["symbol_deltas"].as_array().unwrap();
    assert_eq!(deltas.len(), row.deltas, "{label}");
    for delta in deltas {
        assert!(
            delta.get("counterpart_fingerprint").is_some(),
            "{label}: the key is always written: {delta}"
        );
    }
    let of_kind = |kind: &str| {
        deltas
            .iter()
            .filter(|delta| delta["kind"] == kind)
            .collect::<Vec<_>>()
    };
    if row.paired {
        let (removed, added) = (of_kind("removed"), of_kind("added"));
        assert_eq!((removed.len(), added.len()), (1, 1), "{label}");
        assert_eq!(
            removed[0]["counterpart_fingerprint"], added[0]["fingerprint"],
            "{label}"
        );
        assert_eq!(
            added[0]["counterpart_fingerprint"], removed[0]["fingerprint"],
            "{label}"
        );
    } else {
        for delta in deltas {
            assert!(
                delta["counterpart_fingerprint"].is_null(),
                "{label}: {delta}"
            );
        }
    }

    // The CSV column carries the same value on the same entry.
    let records: Vec<_> = compare_csv_records(report)
        .into_iter()
        .filter(|record| record[compare_column::RECORD_TYPE] == "symbol-delta")
        .collect();
    assert_eq!(records.len(), deltas.len(), "{label}");
    for delta in deltas {
        let record = records
            .iter()
            .find(|record| {
                record[compare_column::FINGERPRINT] == delta["fingerprint"].as_str().unwrap()
                    && record[compare_column::CHANGE_KIND] == delta["kind"].as_str().unwrap()
            })
            .unwrap_or_else(|| unreachable!("{label}: no CSV record for {delta}"));
        assert_eq!(
            record[compare_column::COUNTERPART_FINGERPRINT],
            delta["counterpart_fingerprint"].as_str().unwrap_or(""),
            "{label}"
        );
    }

    // The text writes a pair as one `replaced` line and every other named
    // entry as one line of its own.
    let text = rendered_compare_text(report);
    let listed = text
        .lines()
        .filter(|line| {
            ["added", "removed", "resized", "modified", "replaced"]
                .iter()
                .any(|kind| line.starts_with(&format!("  {kind} ")))
        })
        .count();
    let named = deltas
        .iter()
        .filter(|delta| !delta["name"].is_null())
        .count();
    assert_eq!(listed, named - usize::from(row.paired), "{label}\n{text}");
    let replaced = text
        .lines()
        .filter(|line| line.starts_with("  replaced "))
        .count();
    assert_eq!(replaced, usize::from(row.paired), "{label}\n{text}");
    if row.paired {
        let (removed, added) = (of_kind("removed")[0], of_kind("added")[0]);
        let net = removed["size_delta_bytes"].as_i64().unwrap()
            + added["size_delta_bytes"].as_i64().unwrap();
        let line = format!(
            "  replaced n {} -> {} {net:+} bytes",
            removed["fingerprint"].as_str().unwrap(),
            added["fingerprint"].as_str().unwrap()
        );
        assert!(text.lines().any(|found| found == line), "{label}\n{text}");
        assert!(!text.contains("  removed n "), "{label}\n{text}");
        assert!(!text.contains("  added n "), "{label}\n{text}");
    }
    if named < deltas.len() {
        let unnamed = deltas.len() - named;
        assert!(
            text.contains(&format!(
                "note: {unnamed} of {} recorded symbol changes have no name",
                deltas.len()
            )),
            "{label}\n{text}"
        );
    }
}

/// The text orders every line, `replaced` ones included, by the size change it
/// states, and breaks a tie by fingerprint.
#[test]
fn replaced_line_sorts_by_net_delta() {
    let report = pairing_comparison(
        &[
            (Some("p"), "p-old", 100),
            (Some("q"), "q-old", 7),
            (Some("w"), "w-old", 9),
            (Some("y_removed"), "y", 30),
            (Some("z_removed"), "z", 50),
        ],
        &[
            (Some("p"), "p-new", 98),
            (Some("q"), "q-new", 80),
            (Some("w"), "w-new", 9),
            (Some("x_added"), "x", 50),
        ],
    );
    let text = rendered_compare_text(&report);
    let delta = |kind: &str, name: &str| {
        report
            .symbol_deltas
            .iter()
            .find(|delta| delta.kind == kind && delta.name.as_deref() == Some(name))
            .unwrap()
    };
    let replaced = |name: &str, net: &str| {
        let (removed, added) = (delta("removed", name), delta("added", name));
        format!(
            "  replaced {name} {} -> {} {net} bytes\n",
            removed.fingerprint, added.fingerprint
        )
    };
    let position = |line: &str| {
        text.find(line)
            .unwrap_or_else(|| unreachable!("missing {line:?} in\n{text}"))
    };

    let (x_line, z_line) = (
        format!(
            "  added x_added {} +50 bytes\n",
            delta("added", "x_added").fingerprint
        ),
        format!(
            "  removed z_removed {} -50 bytes\n",
            delta("removed", "z_removed").fingerprint
        ),
    );
    let (first, second) =
        if delta("added", "x_added").fingerprint < delta("removed", "z_removed").fingerprint {
            (x_line, z_line)
        } else {
            (z_line, x_line)
        };
    let y_line = format!(
        "  removed y_removed {} -30 bytes\n",
        delta("removed", "y_removed").fingerprint
    );
    let order = [
        position(&replaced("q", "+73")),
        position(&first),
        position(&second),
        position(&y_line),
        position(&replaced("p", "-2")),
        position(&replaced("w", "+0")),
    ];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
}

/// Text lists the twenty largest symbol changes and counts the rest; the
/// nameless note still counts every recorded entry.
#[test]
fn symbol_changes_list_the_largest_and_count_the_rest() {
    let after: Vec<PairingEntry> = (1_u64..=25)
        .map(|size| {
            let name: &'static str = Box::leak(format!("grown_{size:02}").into_boxed_str());
            (Some(name), name, size * 10)
        })
        .collect();
    let report = pairing_comparison(&[(None, "stripped", 7)], &after);
    assert_eq!(report.symbol_deltas.len(), 26);
    let text = rendered_compare_text(&report);
    let listed: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  added grown_"))
        .collect();
    assert_eq!(listed.len(), 20, "{text}");
    assert!(listed[0].starts_with("  added grown_25 "), "{text}");
    assert!(listed[19].starts_with("  added grown_06 "), "{text}");
    assert!(text.contains("\n  5 more symbol changes\n"), "{text}");
    assert!(
        text.contains("  note: 1 of 26 recorded symbol changes has no name"),
        "{text}"
    );
}

/// The coarse summaries come first: ownership, then stems, then the symbol
/// list, then the duplicate groups under a heading of their own.
#[test]
fn compare_text_orders_summaries_before_symbol_changes() {
    let report = pairing_comparison(
        &[
            (Some("probe<f::$_0>"), "probe-0", 10),
            (Some("probe<f::$_1>"), "probe-1", 10),
        ],
        &[(Some("probe<f::$_0>"), "probe-0", 10)],
    );
    assert!(!report.stem_deltas.is_empty());
    assert!(!report.duplicate_group_deltas.is_empty());
    let text = rendered_compare_text(&report);
    let position = |heading: &str| {
        text.find(heading)
            .unwrap_or_else(|| unreachable!("missing {heading:?} in\n{text}"))
    };

    let order = [
        position("data segment bytes:"),
        position("ownership delta:"),
        position("stem delta, body count changed:"),
        position("symbol changes:"),
        position("duplicate group changes:"),
        position("assumption:"),
    ];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    assert!(
        text.contains("duplicate group changes:\n  exact "),
        "{text}"
    );
    assert!(
        !text.lines().any(|line| line.starts_with("  duplicate ")),
        "{text}"
    );
    let none = pairing_comparison(&[(Some("a"), "a", 4)], &[(Some("a"), "a", 4)]);
    assert!(!rendered_compare_text(&none).contains("duplicate group changes:"));
}

/// The identity assumption fits one text line of at most 300 characters.
#[test]
fn symbol_identity_assumption_fits_a_line() {
    let line = format!("assumption: {SYMBOL_IDENTITY_CHANGED}");
    assert!(line.len() <= 300, "{} characters", line.len());
}

/// A name that several symbols carry is not one symbol, so the modified count
/// agrees with the replacement pairing that refuses to pair it.
#[test]
fn a_name_shared_by_identical_copies_is_not_a_modified_symbol() {
    let copies = |seeds: &[&[u8]]| {
        seeds
            .iter()
            .map(|seed| comparison_symbol(Some("memcpy"), seed, 4))
            .collect::<Vec<_>>()
    };
    let shared = symbol_comparison(copies(&[b"same", b"same"]), copies(&[b"changed"]));
    assert_eq!(shared.symbol_changes.modified_named_symbols, 0);
    assert!(
        shared
            .symbol_deltas
            .iter()
            .all(|delta| delta.counterpart.is_none())
    );

    let single = symbol_comparison(copies(&[b"same"]), copies(&[b"changed"]));
    assert_eq!(single.symbol_changes.modified_named_symbols, 1);
}
