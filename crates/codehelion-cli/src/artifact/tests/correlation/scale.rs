//! One source-run correlation at the scale of an optimized real binary.

use super::*;
use crate::cli::DEFAULT_ARTIFACT_TIMEOUT_SECONDS;
use codehelion_store::query::SourceResolvedSymbol;

/// Sizes of one correlation input, taken from an optimized real binary.
struct CorrelationScale {
    files: usize,
    symbols: usize,
    units: usize,
    fragments: usize,
    source_map_entries: usize,
    compiler_facts: usize,
}

/// The correlation input one `artifact analyze --source-run` receives.
struct CorrelationInput {
    artifact: ArtifactIr,
    units: Vec<SourceUnitIdentity>,
    fragments: Vec<SourceFragmentIdentity>,
    instantiations: Vec<SourceInstantiation>,
    resolved_symbols: Vec<SourceResolvedSymbol>,
    resolved_calls: Vec<SourceResolvedCall>,
    locations: Vec<SourceMapLocation>,
}

/// Build a correlation input of the requested size.
///
/// Sources are spread over many files and symbols land on many source lines, so
/// the answer to any one location question stays small. What grows here is the
/// number of questions and the number of recorded sources, which is the pairing
/// a per-symbol rescan turns into a product.
#[allow(
    clippy::too_many_lines,
    reason = "one fixture describes one whole input"
)]
fn correlation_input(scale: &CorrelationScale) -> CorrelationInput {
    let file_path = |index: usize| format!("src/module{}.rs", index % scale.files);
    let units: Vec<_> = (0..scale.units)
        .map(|position| {
            let ordinal = u32::try_from(position / scale.files).unwrap_or(u32::MAX);
            SourceUnitIdentity {
                fingerprint: UnitFingerprint::from_bytes(fingerprint_of("unit", position)),
                build_variant_fingerprint: BuildVariantFingerprint::from_bytes([4; 16]),
                unit_kind: "function".to_owned(),
                occurrence_ordinal: ordinal.saturating_add(1),
                file_path: file_path(position),
                name: Some(format!("unit{position}")),
                start_line: Some(ordinal.saturating_mul(20).saturating_add(1)),
                end_line: Some(ordinal.saturating_mul(20).saturating_add(16)),
            }
        })
        .collect();
    let fragments: Vec<_> = (0..scale.fragments)
        .map(|position| {
            let ordinal = u32::try_from(position / scale.files).unwrap_or(u32::MAX);
            SourceFragmentIdentity {
                fingerprint: FragmentFingerprint::from_bytes(fingerprint_of("fragment", position)),
                finding_id: FindingId::from_bytes(fingerprint_of("finding", position)),
                clone_group_fingerprint: CloneGroupFingerprint::from_bytes(fingerprint_of(
                    "group",
                    position / 2,
                )),
                is_canonical: position % 2 == 0,
                clone_confidence: 1.0,
                build_variant_fingerprint: BuildVariantFingerprint::from_bytes([4; 16]),
                file_path: file_path(position),
                start_line: Some(ordinal.saturating_mul(20).saturating_add(2)),
                end_line: Some(ordinal.saturating_mul(20).saturating_add(12)),
            }
        })
        .collect();
    let mut artifact = ArtifactIr::empty(BinaryFormat::Elf, b"scale");
    artifact.symbols.extend((0..scale.symbols).map(|position| {
        // Every tenth symbol names a line no source unit covers, which is the
        // shape that falls through to the compiler-evidence passes.
        let unmapped = position % 10 == 0;
        let line = if unmapped {
            u32::MAX
        } else {
            u32::try_from(position / scale.files).unwrap_or(u32::MAX) % 20 * 20 + 4
        };
        let name = if position % 20 == 0 {
            format!("crate::render{position}::<String>")
        } else {
            format!("helper{position}")
        };
        codehelion_artifact::ArtifactSymbol {
            fingerprint: codehelion_artifact::ArtifactFingerprint::from_content(
                "symbol",
                &position.to_le_bytes(),
            ),
            name: Some(name),
            exported: false,
            section: Some(1),
            offset: u64::try_from(position)
                .unwrap_or(u64::MAX)
                .saturating_mul(16),
            size: 16,
            size_inferred: false,
            code: Vec::new(),
            normalized: None,
            body_fingerprint: None,
            inline_stack: vec![codehelion_artifact::ArtifactInlineFrame {
                evidence_kind: codehelion_artifact::ArtifactSourceLocationEvidenceKind::Dwarf,
                source: format!("/work/{}", file_path(position)),
                line: Some(line),
                column: None,
            }],
            content_fingerprint: None,
            identity_by_order: false,
        }
    }));
    let instantiations = (0..scale.compiler_facts)
        .map(|position| SourceInstantiation {
            definition: format!("crate::render{position}"),
            artifact_match_key: None,
            instantiation_key: format!("crate::render{position}::<String>"),
            file_path: format!("/work/{}", file_path(position)),
            line: 4,
            definition_end_line: Some(16),
            translation_unit: format!("src/module{position}.rs"),
        })
        .collect();
    let resolved_symbols = (0..scale.compiler_facts)
        .map(|position| SourceResolvedSymbol {
            name: format!("helper{position}"),
            file_path: format!("/work/{}", file_path(position)),
            line: 4,
            macro_definition: None,
        })
        .collect();
    let resolved_calls = (0..scale.compiler_facts)
        .map(|position| SourceResolvedCall {
            target_name: format!("helper{position}"),
            file_path: format!("/work/{}", file_path(position)),
            line: 4,
        })
        .collect();
    let generated_span = u64::try_from(scale.symbols)
        .unwrap_or(u64::MAX)
        .saturating_mul(16);
    let locations = (0..scale.source_map_entries)
        .map(|position| SourceMapLocation {
            generated_offset: u64::try_from(position)
                .unwrap_or(u64::MAX)
                .saturating_mul(4)
                % generated_span.max(1),
            source_url: format!("/work/{}", file_path(position)),
            source_line: Some(4),
        })
        .collect();
    CorrelationInput {
        artifact,
        units,
        fragments,
        instantiations,
        resolved_symbols,
        resolved_calls,
        locations,
    }
}

/// A distinct stable identity for one fixture record.
fn fingerprint_of(domain: &str, position: usize) -> [u8; 16] {
    codehelion_artifact::ArtifactFingerprint::from_content(domain, &position.to_le_bytes())
        .as_bytes()
}

/// One source-run correlation at the scale of an optimized real binary.
///
/// Parsing, correlation, persistence, and rendering share one deadline, so the
/// work correlation does decides whether the command finishes at all. Every
/// pass here visits each artifact symbol; rescanning a whole input list inside
/// those visits makes the work the product of two input sizes rather than
/// their sum, and at these sizes that product is the difference between
/// seconds and a timeout no flag can raise usefully.
#[test]
fn source_run_correlation_stays_within_the_analysis_deadline() {
    let input = correlation_input(&CorrelationScale {
        files: 2_000,
        symbols: 50_000,
        units: 20_000,
        fragments: 4_000,
        source_map_entries: 200_000,
        compiler_facts: 5_000,
    });

    let started = std::time::Instant::now();
    let mut rows = correlate_debug_locations(
        &input.artifact,
        FilePath::new("/work"),
        &input.units,
        &input.fragments,
        &input.instantiations,
        &input.resolved_symbols,
        &input.resolved_calls,
        BuildVariantFingerprint::from_bytes([5; 16]),
    );
    enrich_source_map_evidence(
        &input.artifact,
        FilePath::new("/work"),
        &input.units,
        &input.fragments,
        &input.locations,
        BuildVariantFingerprint::from_bytes([5; 16]),
        &mut rows,
    );
    enrich_linker_map_evidence(
        &input.artifact,
        &input.units,
        &[],
        BuildVariantFingerprint::from_bytes([5; 16]),
        &mut rows,
    );
    reconcile_unmapped_sources(&input.units, &input.fragments, &mut rows);
    let elapsed = started.elapsed();

    assert!(
        !rows.mappings.is_empty(),
        "the measured correlation established no mapping at all"
    );
    let mapped: BTreeSet<[u8; 16]> = rows
        .mappings
        .iter()
        .map(|mapping| mapping.artifact_symbol_fingerprint)
        .collect();
    assert!(
        rows.unmapped_symbols
            .iter()
            .all(|unmapped| !mapped.contains(&unmapped.artifact_symbol_fingerprint)),
        "a symbol that gained a mapping is still reported as unmapped"
    );
    assert!(
        elapsed < Duration::from_secs(DEFAULT_ARTIFACT_TIMEOUT_SECONDS),
        "correlating {} symbols against {} units and {} source-map entries took {elapsed:?}",
        input.artifact.symbols.len(),
        input.units.len(),
        input.locations.len(),
    );
}

/// Clone-group attribution and savings read each group's own mappings, so the
/// work grows with the groups plus the mappings and not with their product.
#[test]
fn group_attribution_stays_within_the_analysis_deadline_at_scale() {
    const GROUPS: usize = 40_000;
    let variant = BuildVariantFingerprint::from_bytes([4; 16]);
    let mut clone_fragments = Vec::with_capacity(GROUPS * 2);
    let mut mappings = Vec::with_capacity(GROUPS);
    for group in 0..GROUPS {
        let group_fingerprint = CloneGroupFingerprint::from_bytes(fingerprint_of("group", group));
        for (member, is_canonical) in [(0, true), (1, false)] {
            let position = group * 2 + member;
            clone_fragments.push(SourceFragmentIdentity {
                fingerprint: FragmentFingerprint::from_bytes(fingerprint_of("fragment", position)),
                finding_id: FindingId::from_bytes(fingerprint_of("finding", position)),
                clone_group_fingerprint: group_fingerprint,
                is_canonical,
                clone_confidence: 1.0,
                build_variant_fingerprint: variant,
                file_path: format!("src/module{}.rs", group % 100),
                start_line: Some(1),
                end_line: Some(3),
            });
        }
        mappings.push(ArtifactAnalysisMapping {
            schema_version: SOURCE_ARTIFACT_MAPPING_SCHEMA_VERSION.to_owned(),
            artifact_symbol_fingerprint: fingerprint_of("symbol", group),
            source_kind: ArtifactAnalysisSourceKind::Fragment,
            source_fingerprint: fingerprint_of("fragment", group * 2 + 1),
            source_instance_fingerprint: fingerprint_of("finding", group * 2 + 1),
            source_build_variant_fingerprint: variant,
            evidence: MappingEvidence::new(
                vec![MappingEvidenceFact::WholeSymbolAttribution],
                1,
                false,
            ),
            attributed_bytes: Some(8),
            build_variant_fingerprint: BuildVariantFingerprint::from_bytes([5; 16]),
        });
    }
    let rows = CorrelationRows {
        mappings,
        unmapped_symbols: Vec::new(),
        unmapped_sources: Vec::new(),
        clone_fragments,
    };

    let started = std::time::Instant::now();
    let attributions =
        clone_group_attributions(&ArtifactIr::empty(BinaryFormat::Elf, b"scale"), &rows);
    let savings = clone_group_savings(&rows);
    let elapsed = started.elapsed();

    assert_eq!(attributions.len(), GROUPS);
    assert!(attributions.iter().all(|attribution| {
        (
            attribution.members,
            attribution.attributed_noncanonical_members,
            attribution.duplicated_bytes,
        ) == (2, 1, Some(8))
    }));
    assert_eq!(savings.len(), GROUPS);
    assert!(savings.iter().all(|saving| saving.duplicated_bytes == 8));
    assert!(
        elapsed < Duration::from_secs(DEFAULT_ARTIFACT_TIMEOUT_SECONDS),
        "attributing {GROUPS} groups took {elapsed:?}"
    );
}
