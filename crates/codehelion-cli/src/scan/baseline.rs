//! Loading and applying accepted-finding baselines.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the implementation module shares baseline helpers across scan modes"
)]

use super::{
    BTreeMap, BaselineMode, BuildVariant, ContentHash, Path, Result, as_u64, bail, report, suppress,
};

/// A baseline a scan was told to apply.
pub(crate) struct ScanBaseline {
    /// The file as it was named on the command line.
    file: String,
    /// What the scan was told to do with the entries.
    mode: BaselineMode,
    /// The frozen entries for this run's build variant.
    entries: crate::baseline::BaselinePartition,
    /// The group ids it froze and the largest occurrence count each covers.
    covered: BTreeMap<String, u64>,
}

impl ScanBaseline {
    /// A digest of the frozen set, for recording which one a run was reported
    /// against.
    ///
    /// The file's path and the order its entries are written in change nothing
    /// about what is hidden. The covered count belongs in the digest: adding
    /// an occurrence changes whether an otherwise identical group is hidden.
    pub(crate) fn digest(&self) -> String {
        let mut joined = String::new();
        for (id, instances) in &self.covered {
            joined.push_str(id);
            joined.push(':');
            joined.push_str(&instances.to_string());
            joined.push('\n');
        }
        ContentHash::of(joined.as_bytes()).as_str().to_string()
    }
}

/// Load the baseline a scan was given and register it as a suppression rule.
///
/// Every scan partition must have a matching baseline partition and detector
/// contract. Continuing without one would make a request to hide known
/// findings look like a successful scan while covering a different result.
///
/// # Errors
///
/// Returns an error when the file cannot be read, is not a baseline this build
/// understands, has no matching partition, or has incompatible detector
/// versions. A named file that cannot be applied is a mistake worth stopping
/// for; silently scanning without it would report findings the user asked to
/// have hidden.
pub(crate) fn load_baseline(
    path: Option<&Path>,
    mode: BaselineMode,
    rules: &mut suppress::Rules,
    variant: &BuildVariant,
    detectors: &[(String, String)],
    min_clone_tokens: u32,
) -> Result<Option<ScanBaseline>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let baseline = crate::baseline::Baseline::load(path)?;
    let variant_fingerprint = variant.fingerprint();
    let Some(entries) = baseline.partition(&variant_fingerprint) else {
        bail!(
            "baseline {} does not describe this scan: it has no partition for build variant {}",
            path.display(),
            variant_fingerprint
        );
    };
    let fit = entries.compatibility(detectors, i64::from(min_clone_tokens));
    if let Some(reason) = fit.mismatch {
        bail!(
            "baseline {} does not describe this scan: {reason}",
            path.display()
        );
    }
    let covered: BTreeMap<String, u64> = entries
        .entries
        .iter()
        .map(|entry| (entry.group.clone(), entry.instances))
        .collect();
    let file = path.display().to_string();
    // Compare mode registers no rule: it is the mode for reading what moved,
    // and a report with the known half hidden cannot answer that.
    if mode == BaselineMode::Suppress {
        rules.add_baseline(&file, covered.clone());
    }
    Ok(Some(ScanBaseline {
        file,
        mode,
        entries: entries.clone(),
        covered,
    }))
}

/// Whether a baseline made from this run would freeze `group`, decided by the
/// rule [`crate::baseline::could_be_frozen`] that freezing itself uses.
fn freezable(group: &report::Group) -> bool {
    let suppressed = group.suppressed.as_ref();
    crate::baseline::could_be_frozen(
        suppressed.is_some_and(|reason| reason.kind == report::SuppressionKind::Noise),
        suppressed
            .filter(|reason| reason.kind == report::SuppressionKind::Rule)
            .map(|reason| reason.scope.as_deref().unwrap_or_default()),
    )
}

/// Whether the baseline froze `group`.
fn covered_by(baseline: &ScanBaseline, group: &report::Group) -> bool {
    baseline.covered.contains_key(group.fingerprint.as_str())
}

/// Count this run against the baseline, and mark each group with where it
/// stands relative to it.
///
/// An entry counts as matched when the duplication it froze is still detected,
/// whichever rule ended up hiding it: the question a stale count answers is
/// whether the duplication is gone, not which reason won.
pub(crate) fn apply_baseline(
    baseline: &ScanBaseline,
    groups: &mut [report::Group],
) -> report::BaselineStatus {
    let scanned: Vec<crate::baseline::ScanGroup<'_>> = groups
        .iter()
        .map(|group| crate::baseline::ScanGroup {
            group: group.fingerprint.as_str(),
            instances: as_u64(group.members.len()),
            duplicated_tokens: report::duplicated_tokens(group),
            sites: group
                .members
                .iter()
                .map(|member| (member.file.as_str(), member.unit.as_deref()))
                .collect(),
            freezable: freezable(group),
        })
        .collect();
    let delta = baseline.entries.delta(&scanned);

    let derived: BTreeMap<&str, &crate::baseline::Appeared> = delta
        .appeared
        .iter()
        .map(|appeared| (appeared.group.as_str(), appeared))
        .collect();
    let expanded: BTreeMap<&str, &crate::baseline::Expanded> = delta
        .expanded
        .iter()
        .map(|entry| (entry.group.as_str(), entry))
        .collect();
    for group in groups.iter_mut() {
        let appeared = derived.get(group.fingerprint.as_str());
        let expansion = expanded.get(group.fingerprint.as_str());
        // Hidden by another rule and never frozen: the baseline has no say.
        if appeared.is_none() && !covered_by(baseline, group) && !freezable(group) {
            group.baseline = None;
            continue;
        }
        group.baseline = Some(report::GroupBaseline {
            state: if expansion.is_some() {
                report::GROUP_EXPANDED
            } else if appeared.is_some() {
                report::GROUP_NEW
            } else {
                report::GROUP_CONTINUING
            }
            .to_string(),
            added_instances: expansion.map(|entry| entry.added_instances),
            derived_from: appeared
                .and_then(|appeared| appeared.derived_from.as_ref())
                .map(|derivation| report::Derivation {
                    group: derivation.group.clone(),
                    shared_sites: derivation.shared_sites,
                }),
        });
    }

    report::BaselineStatus {
        file: baseline.file.clone(),
        mode: baseline.mode.name().to_string(),
        entries: as_u64(baseline.covered.len()),
        matched: delta.continuing,
        stale: as_u64(delta.gone.len()),
        appeared: as_u64(delta.appeared.len()),
        expanded: as_u64(delta.expanded.len()),
        // A committed baseline can carry any count, so totals saturate.
        expanded_instances: delta
            .expanded
            .iter()
            .map(|entry| entry.added_instances)
            .fold(0, u64::saturating_add),
        stale_tokens: delta
            .gone
            .iter()
            .map(|entry| entry.duplicated_tokens)
            .fold(0, u64::saturating_add),
        appeared_tokens: delta
            .appeared
            .iter()
            .map(|entry| entry.duplicated_tokens)
            .fold(0, u64::saturating_add),
        expanded_tokens: delta
            .expanded
            .iter()
            .map(|entry| entry.added_tokens)
            .fold(0, u64::saturating_add),
        gone: delta
            .gone
            .iter()
            .map(|entry| report::GoneGroup {
                group: entry.group.clone(),
                clone_type: entry.clone_type.clone(),
                duplicated_tokens: entry.duplicated_tokens,
                anchor: entry.anchor.as_ref().map(|anchor| report::GoneAnchor {
                    file: anchor.file.clone(),
                    start_line: anchor.start_line,
                    end_line: anchor.end_line,
                    unit: anchor.unit.clone(),
                }),
            })
            .collect(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{BTreeMap, BaselineMode, ScanBaseline, apply_baseline};
    use crate::baseline::{BaselinePartition, Entry, Provenance};

    fn entry(group: &str, instances: u64, duplicated_tokens: u64) -> Entry {
        Entry {
            group: group.to_string(),
            clone_type: "type-1".to_string(),
            instances,
            duplicated_tokens,
            occurrences: Vec::new(),
            anchor: None,
        }
    }

    /// Entries whose recorded token counts overflow when added still produce
    /// a status, and nothing is matched that the baseline did not hold.
    #[test]
    fn a_baseline_carrying_overflowing_counts_is_totalled_without_wrapping() {
        let entries = vec![entry("aa11", 2, u64::MAX), entry("bb22", 2, u64::MAX)];
        let covered: BTreeMap<String, u64> = entries
            .iter()
            .map(|entry| (entry.group.clone(), entry.instances))
            .collect();
        let baseline = ScanBaseline {
            file: "baseline.json".to_string(),
            mode: BaselineMode::Compare,
            entries: BaselinePartition {
                from_run: 1,
                build_variant: Provenance {
                    mode: "fast".to_string(),
                    normalization_version: 1,
                    fingerprint: "00".to_string(),
                },
                detector_versions: Vec::new(),
                min_clone_tokens: 20,
                entries,
            },
            covered,
        };

        let status = apply_baseline(&baseline, &mut []);
        assert_eq!(status.entries, 2);
        assert_eq!(status.stale, 2);
        assert_eq!(status.matched, 0);
        assert_eq!(status.stale_tokens, u64::MAX);
    }
}
