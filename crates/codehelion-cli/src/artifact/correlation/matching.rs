//! Correlation fallback matching and attribution.

use super::{
    BTreeMap, SourceFragmentIdentity, SourceInstantiation, SourceResolvedSymbol, SourceUnitIdentity,
};
use std::path::Path as FilePath;

mod correlate;
mod name;
mod predicate;

pub(in crate::artifact) use correlate::{
    assign_unambiguous_fragment_bytes, combine_fallback_mappings, correlate_generic_origin,
    correlate_symbol_name, enrich_call_graph_evidence,
};
pub(in crate::artifact) use name::{
    canonical_symbol_name, normalized_clang_template_display_name,
    normalized_clang_template_owner_name, normalized_generic_instantiation_key,
    uniformly_separated,
};
pub(in crate::artifact) use predicate::{
    source_fragment_matches, source_generic_unit_matches, source_template_definition_contains_unit,
    source_unit_matches,
};

/// The scan's source occurrences, prepared once for repeated lookups.
///
/// Every correlation pass asks the same two questions for each artifact symbol,
/// inline frame, resolved call, and source-map token: which units and which
/// clone fragments does this file and line name. Answering them by walking the
/// whole scan each time makes the work the product of the artifact size and the
/// scan size. The lists are therefore grouped by file once, and each lookup
/// narrows to one file before the exact predicates below decide.
///
/// Within a file the records are kept in start-line order, so a lookup reads
/// the few records whose extent can reach its line rather than the file's whole
/// population.
///
/// The grouping is only a narrowing step: the records it returns are a superset
/// of the matches, and membership is still settled by the same `source_*_matches`
/// predicates every other caller uses, so no comparison rule exists twice.
pub(in crate::artifact) struct SourceLocationIndex<'source> {
    scan_root: &'source FilePath,
    units: &'source [SourceUnitIdentity],
    fragments: &'source [SourceFragmentIdentity],
    scan_root_prefix: String,
    units_by_file: BTreeMap<String, FileExtents>,
    units_by_name: BTreeMap<String, Vec<usize>>,
    fragments_by_file: BTreeMap<String, FileExtents>,
}

/// One file's records, ordered by the line each one starts on.
#[derive(Default)]
struct FileExtents {
    /// `(start line, position)` of records with a well-formed line extent.
    ranged: Vec<(u32, usize)>,
    /// Longest `end - start` among `ranged`, which bounds how far before a line
    /// a record can start and still reach it.
    max_span: u32,
    /// Records without a well-formed extent, which no line can rule out.
    open: Vec<usize>,
}

impl FileExtents {
    fn push(&mut self, position: usize, start: Option<u32>, end: Option<u32>) {
        match (start, end) {
            (Some(start), Some(end)) if start <= end => {
                self.max_span = self.max_span.max(end - start);
                self.ranged.push((start, position));
            }
            _ => self.open.push(position),
        }
    }

    /// Positions of the records that can match a line in `window`, or of every
    /// record when no line narrows the question.
    fn candidates(&self, window: Option<(u32, u32)>, out: &mut Vec<usize>) {
        out.extend_from_slice(&self.open);
        let ranged = match window {
            None => self.ranged.as_slice(),
            Some((first, last)) => {
                let earliest = first.saturating_sub(self.max_span);
                let begin = self.ranged.partition_point(|(start, _)| *start < earliest);
                let end = self.ranged.partition_point(|(start, _)| *start <= last);
                self.ranged.get(begin..end).unwrap_or_default()
            }
        };
        out.extend(ranged.iter().map(|(_, position)| *position));
    }
}

/// Group `records` by file, each file's extents ready for line lookups.
fn extents_by_file<T>(
    records: &[T],
    location: impl Fn(&T) -> (&str, Option<u32>, Option<u32>),
) -> BTreeMap<String, FileExtents> {
    let mut by_file: BTreeMap<String, FileExtents> = BTreeMap::new();
    for (position, record) in records.iter().enumerate() {
        let (file_path, start, end) = location(record);
        by_file
            .entry(uniformly_separated(file_path))
            .or_default()
            .push(position, start, end);
    }
    for extents in by_file.values_mut() {
        extents.ranged.sort_unstable();
    }
    by_file
}

impl<'source> SourceLocationIndex<'source> {
    pub(in crate::artifact) fn new(
        scan_root: &'source FilePath,
        units: &'source [SourceUnitIdentity],
        fragments: &'source [SourceFragmentIdentity],
    ) -> Self {
        let mut units_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (position, unit) in units.iter().enumerate() {
            if let Some(name) = unit.name.as_deref().and_then(canonical_symbol_name) {
                units_by_name.entry(name).or_default().push(position);
            }
        }
        let units_by_file = extents_by_file(units, |unit| {
            (unit.file_path.as_str(), unit.start_line, unit.end_line)
        });
        let fragments_by_file = extents_by_file(fragments, |fragment| {
            (
                fragment.file_path.as_str(),
                fragment.start_line,
                fragment.end_line,
            )
        });
        let mut scan_root_prefix = uniformly_separated(&scan_root.to_string_lossy());
        if scan_root_prefix.ends_with('/') {
            scan_root_prefix.pop();
        }
        Self {
            scan_root,
            units,
            fragments,
            scan_root_prefix,
            units_by_file,
            units_by_name,
            fragments_by_file,
        }
    }

    /// The two spellings under which a scanned file can be recorded.
    ///
    /// Debug information names a file either the way the project spells it or
    /// with the scan root in front, and [`paths_match`] accepts both readings.
    fn file_keys(&self, source_path: &str) -> (String, Option<String>) {
        let direct = uniformly_separated(source_path);
        let inside_root = direct
            .strip_prefix(self.scan_root_prefix.as_str())
            .and_then(|inside| inside.strip_prefix('/'))
            .map(ToOwned::to_owned);
        (direct, inside_root)
    }

    /// The records of one file that can match a line in `window`, in the order
    /// the scan reported them.
    fn in_file<'records, T>(
        &self,
        index: &BTreeMap<String, FileExtents>,
        records: &'records [T],
        source_path: &str,
        window: Option<(u32, u32)>,
    ) -> impl Iterator<Item = &'records T> + use<'records, T> {
        let (direct, inside_root) = self.file_keys(source_path);
        let mut positions = Vec::new();
        for key in std::iter::once(direct).chain(inside_root) {
            if let Some(extents) = index.get(&key) {
                extents.candidates(window, &mut positions);
            }
        }
        positions.sort_unstable();
        positions
            .into_iter()
            .filter_map(move |position| records.get(position))
    }

    fn units_in_file(
        &self,
        source_path: &str,
        window: Option<(u32, u32)>,
    ) -> impl Iterator<Item = &'source SourceUnitIdentity> + use<'source> {
        self.in_file(&self.units_by_file, self.units, source_path, window)
    }

    fn fragments_in_file(
        &self,
        source_path: &str,
        window: Option<(u32, u32)>,
    ) -> impl Iterator<Item = &'source SourceFragmentIdentity> + use<'source> {
        self.in_file(&self.fragments_by_file, self.fragments, source_path, window)
    }

    /// Units whose file and line extent contain one artifact-side location.
    pub(in crate::artifact) fn units_at(
        &self,
        source_path: &str,
        source_line: Option<u32>,
    ) -> Vec<&'source SourceUnitIdentity> {
        self.units_in_file(source_path, source_line.map(|line| (line, line)))
            .filter(|unit| source_unit_matches(source_path, source_line, self.scan_root, unit))
            .collect()
    }

    /// Clone fragments whose file and line extent contain one location.
    pub(in crate::artifact) fn fragments_at(
        &self,
        source_path: &str,
        source_line: Option<u32>,
    ) -> Vec<&'source SourceFragmentIdentity> {
        self.fragments_in_file(source_path, source_line.map(|line| (line, line)))
            .filter(|fragment| {
                source_fragment_matches(source_path, source_line, self.scan_root, fragment)
            })
            .collect()
    }

    /// Units a compiler's generic-definition anchor names.
    fn generic_units_at(
        &self,
        instantiation: &SourceInstantiation,
        include_definition_extent: bool,
    ) -> Vec<&'source SourceUnitIdentity> {
        // The anchor line, the line after it, and the definition extent a
        // class-template member may lie in are the only starts that can match.
        let definition_end = instantiation
            .definition_end_line
            .filter(|_| include_definition_extent)
            .unwrap_or(0);
        let last_start = definition_end.max(instantiation.line.saturating_add(1));
        self.units_in_file(
            &instantiation.file_path,
            Some((instantiation.line, last_start)),
        )
        .filter(|unit| {
            source_generic_unit_matches(
                &instantiation.file_path,
                Some(instantiation.line),
                self.scan_root,
                unit,
            ) || include_definition_extent
                && source_template_definition_contains_unit(instantiation, self.scan_root, unit)
        })
        .collect()
    }

    /// Units whose declared name matches one artifact symbol name.
    fn units_named(&self, artifact_name: &str) -> Vec<&'source SourceUnitIdentity> {
        self.units_by_name
            .get(artifact_name)
            .into_iter()
            .flatten()
            .filter_map(|position| self.units.get(*position))
            .collect()
    }
}

/// Compiler-reported specializations, prepared for per-symbol lookups.
///
/// The three normalized spellings an artifact symbol can be compared against
/// are derived once per specialization instead of once per symbol pairing.
pub(in crate::artifact) struct InstantiationIndex<'source> {
    instantiations: &'source [SourceInstantiation],
    by_instantiation_key: BTreeMap<String, Vec<usize>>,
    by_template_display: BTreeMap<String, Vec<usize>>,
    by_template_owner: BTreeMap<String, Vec<usize>>,
}

impl<'source> InstantiationIndex<'source> {
    pub(in crate::artifact) fn new(instantiations: &'source [SourceInstantiation]) -> Self {
        let mut by_instantiation_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_template_display: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_template_owner: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (position, instantiation) in instantiations.iter().enumerate() {
            if let Some(key) =
                normalized_generic_instantiation_key(&instantiation.instantiation_key)
            {
                by_instantiation_key.entry(key).or_default().push(position);
            }
            let Some(match_key) = instantiation.artifact_match_key.as_deref() else {
                continue;
            };
            if let Some(key) = normalized_clang_template_display_name(match_key) {
                by_template_display.entry(key).or_default().push(position);
            }
            if let Some(key) = normalized_clang_template_owner_name(match_key) {
                by_template_owner.entry(key).or_default().push(position);
            }
        }
        Self {
            instantiations,
            by_instantiation_key,
            by_template_display,
            by_template_owner,
        }
    }

    /// Specializations one artifact symbol name can be compared against.
    ///
    /// Each answer carries whether it was reached through a class-template
    /// owner, which is the only evidence that lets a member body be attributed
    /// through the compiler's definition extent.
    fn matching(
        &self,
        rust_key: Option<&str>,
        template_display_key: Option<&str>,
        template_owner_key: Option<&str>,
    ) -> Vec<(&'source SourceInstantiation, bool)> {
        let mut matched: BTreeMap<usize, bool> = BTreeMap::new();
        for (index, key) in [
            (&self.by_instantiation_key, rust_key),
            (&self.by_template_display, template_display_key),
        ] {
            for position in key.and_then(|key| index.get(key)).into_iter().flatten() {
                matched.entry(*position).or_insert(false);
            }
        }
        for position in template_owner_key
            .and_then(|key| self.by_template_owner.get(key))
            .into_iter()
            .flatten()
        {
            matched.insert(*position, true);
        }
        matched
            .into_iter()
            .filter_map(|(position, owner)| {
                self.instantiations
                    .get(position)
                    .map(|instantiation| (instantiation, owner))
            })
            .collect()
    }
}

/// Compiler-resolved definitions, grouped by the name they can be matched on.
pub(in crate::artifact) struct ResolvedSymbolIndex<'source> {
    resolved_symbols: &'source [SourceResolvedSymbol],
    by_name: BTreeMap<String, Vec<usize>>,
}

impl<'source> ResolvedSymbolIndex<'source> {
    pub(in crate::artifact) fn new(resolved_symbols: &'source [SourceResolvedSymbol]) -> Self {
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (position, resolved) in resolved_symbols.iter().enumerate() {
            if let Some(name) = canonical_symbol_name(&resolved.name) {
                by_name.entry(name).or_default().push(position);
            }
        }
        Self {
            resolved_symbols,
            by_name,
        }
    }

    fn named(&self, artifact_name: &str) -> Vec<&'source SourceResolvedSymbol> {
        self.by_name
            .get(artifact_name)
            .into_iter()
            .flatten()
            .filter_map(|position| self.resolved_symbols.get(*position))
            .collect()
    }
}
