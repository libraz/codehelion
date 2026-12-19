//! Calibration report models and the measurement `artifact compare` records.

use std::path::Path as FilePath;

use anyhow::{Context, Result, bail};
use codehelion_artifact::ArtifactIr;
use codehelion_artifact::metrics::{EstimatedRefactorSavingsBytes, VerifiedSavingsBytes};
use codehelion_store::artifact::{
    ARTIFACT_ANALYSIS_SAVINGS_CALIBRATION_SCHEMA_VERSION, ArtifactAnalysisSavingsCalibration,
    ArtifactSavingsCalibrationStatistics,
};
use codehelion_store::query::IdKind;
use codehelion_store::{BuildVariantFingerprint, CalibrationRecord, Store};
use serde::{Deserialize, Serialize};

use super::input::read_artifact_input;
use super::{BuildVariantEvidence, CalibrationReport, MAX_JSON_DOCUMENT_BYTES};
use crate::cli::ArtifactCompareArgs;

/// Corpus-wide calibration-error summary for one source run.
#[derive(Debug, Serialize)]
pub(super) struct CalibrationSummaryReport {
    pub(super) schema_version: &'static str,
    pub(super) source_run: i64,
    pub(super) statistics: ArtifactSavingsCalibrationStatistics,
    pub(super) strata: Vec<CalibrationStratumReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) comparison: Option<CalibrationComparisonReport>,
}

/// One non-overlapping calibration cohort whose key remains explicit.
#[derive(Debug, Serialize)]
pub(super) struct CalibrationStratumReport {
    pub(super) dimension: &'static str,
    pub(super) key: String,
    pub(super) statistics: ArtifactSavingsCalibrationStatistics,
}

/// An informational comparison with one explicitly supplied prior report.
#[derive(Debug, Serialize)]
pub(super) struct CalibrationComparisonReport {
    pub(super) baseline_path: String,
    pub(super) baseline_schema_version: String,
    pub(super) baseline_source_run: i64,
    pub(super) overall: CalibrationStatisticsDelta,
    pub(super) strata: Vec<CalibrationStratumComparison>,
}

/// One same-key calibration stratum compared across two local reports.
#[derive(Debug, Serialize)]
pub(super) struct CalibrationStratumComparison {
    pub(super) dimension: String,
    pub(super) key: String,
    pub(super) baseline: Option<ArtifactSavingsCalibrationStatistics>,
    pub(super) current: Option<ArtifactSavingsCalibrationStatistics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delta: Option<CalibrationStatisticsDelta>,
}

/// Signed change in reported calibration statistics.
#[derive(Debug, Serialize)]
pub(super) struct CalibrationStatisticsDelta {
    pub(super) samples: i64,
    pub(super) median_absolute_error_bytes: Option<f64>,
    pub(super) p90_absolute_error_bytes: Option<i64>,
    pub(super) relative_error_samples: i64,
    pub(super) median_relative_error: Option<f64>,
    pub(super) p90_relative_error: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CalibrationBaselineReport {
    pub(super) schema_version: String,
    pub(super) source_run: i64,
    pub(super) statistics: ArtifactSavingsCalibrationStatistics,
    pub(super) strata: Vec<CalibrationBaselineStratum>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CalibrationBaselineStratum {
    pub(super) dimension: String,
    pub(super) key: String,
    pub(super) statistics: ArtifactSavingsCalibrationStatistics,
}

/// Whether this comparison asks for a calibration to be recorded.
///
/// `--source-run` and `--clone-group` select it together. An incomplete
/// request is refused by naming the flag that arrived rather than the ones
/// that did not.
fn calibration_requested(args: &ArtifactCompareArgs) -> Result<bool> {
    match (args.source_run.is_some(), args.clone_group.is_some()) {
        (true, true) => Ok(true),
        (true, false) => usage_bail!(
            "--source-run was given without --clone-group; artifact compare records a calibration for one clone group of that run"
        ),
        (false, true) => usage_bail!(
            "--clone-group was given without --source-run; artifact compare records a calibration for that group in one scan run"
        ),
        (false, false) if args.db.is_some() => usage_bail!(
            "--db was given without --source-run and --clone-group; artifact compare saves nothing unless it records a calibration, so there is no database to name"
        ),
        (false, false) => Ok(false),
    }
}

/// Refuse what the `artifact compare` command line alone decides is unusable,
/// before the database is resolved, leased, or either artifact read.
pub(super) fn validate_args(args: &ArtifactCompareArgs) -> Result<()> {
    if !calibration_requested(args)? {
        return Ok(());
    }
    if args.before_build_variant.is_none() {
        usage_bail!("calibration requires --before-build-variant");
    }
    if args.after_build_variant.is_none() {
        usage_bail!("calibration requires --after-build-variant");
    }
    Ok(())
}

/// Resolve the database only for the comparison shape that persists a
/// calibration measurement, whose database defaults exactly like every other
/// command's. A persisted measurement holds its lease for the whole run.
pub(super) fn calibration_database(
    args: &ArtifactCompareArgs,
) -> Result<Option<std::path::PathBuf>> {
    if !calibration_requested(args)? {
        return Ok(None);
    }
    Ok(Some(
        crate::resolve_database(
            crate::scan::DatabaseUse::Recording,
            std::path::Path::new("."),
            args.db.as_deref(),
            args.config.as_deref(),
            false,
        )?
        .2,
    ))
}

/// The full clone-group id `--clone-group` names, resolved in the calibration
/// database before either artifact is parsed.
///
/// The report heading prints an 8-digit prefix, so any unambiguous prefix of
/// at least that length is accepted; a full id is taken as typed.
pub(super) fn calibration_clone_group(
    args: &ArtifactCompareArgs,
    database: Option<&FilePath>,
) -> Result<Option<String>> {
    let (Some(typed), Some(db)) = (args.clone_group.as_deref(), database) else {
        return Ok(None);
    };
    let prefix = typed.to_ascii_lowercase();
    if !prefix.chars().all(|c| c.is_ascii_hexdigit()) || prefix.len() > crate::FULL_ID_CHARS {
        usage_bail!(
            "--clone-group {typed} is not a clone group id: give at least {} and at most {} hexadecimal digits of the id the report prints",
            crate::suppress::MIN_CLONE_ID_CHARS,
            crate::FULL_ID_CHARS
        );
    }
    if prefix.len() == crate::FULL_ID_CHARS {
        return Ok(Some(prefix));
    }
    if prefix.len() < crate::suppress::MIN_CLONE_ID_CHARS {
        usage_bail!(
            "--clone-group {typed} is too short to identify one clone group; give at least {} of the {} digits",
            crate::suppress::MIN_CLONE_ID_CHARS,
            crate::FULL_ID_CHARS
        );
    }
    let store = Store::open_existing(db)
        .with_context(|| format!("opening calibration database {}", db.display()))?;
    let mut groups: Vec<String> = store
        .ids_starting_with(&prefix)?
        .into_iter()
        .filter(|found| found.kind == IdKind::CloneGroup)
        .map(|found| found.id)
        .collect();
    match groups.len() {
        1 => Ok(groups.pop()),
        0 => bail!("no clone group with id {typed} in {}", db.display()),
        count => bail!(
            "--clone-group {typed} names {count} clone groups; give more of one of them: {}",
            groups.join(", ")
        ),
    }
}

pub(super) fn record_comparison_calibration(
    args: &ArtifactCompareArgs,
    clone_group: Option<&str>,
    before: &ArtifactIr,
    after: &ArtifactIr,
    before_variant: Option<&BuildVariantEvidence>,
    after_variant: Option<&BuildVariantEvidence>,
    database: Option<&FilePath>,
) -> Result<Option<CalibrationReport>> {
    let Some(source_run) = args.source_run else {
        return Ok(None);
    };
    let clone_group =
        clone_group.ok_or_else(|| anyhow::anyhow!("calibration clone group is absent"))?;
    let before_variant = before_variant
        .ok_or_else(|| anyhow::anyhow!("calibration before build variant is absent"))?;
    let after_variant = after_variant
        .ok_or_else(|| anyhow::anyhow!("calibration after build variant is absent"))?;
    let (before_key, after_key) = (before.slice_key(), after.slice_key());
    if before_key != after_key {
        bail!(
            "calibration requires before and after artifacts of the same format and architecture: before is {before_key}, after is {after_key}"
        );
    }
    // A container-wide byte difference cannot verify one slice's saving.
    if before_key.universal_slice {
        bail!(
            "calibration requires whole artifacts: the observed byte counts of a slice selected from a universal container include its skipped architectures"
        );
    }
    if before_variant.fingerprint != after_variant.fingerprint {
        bail!("calibration requires equal before and after build variants");
    }
    let db = database.ok_or_else(|| anyhow::anyhow!("calibration database is absent"))?;
    let mut store = Store::open_existing(db)
        .with_context(|| format!("opening calibration database {}", db.display()))?;
    // Analysing the same artifact twice leaves two rows describing one
    // estimate. The store resolves them under its own recency order and names
    // the analysis it took, so re-analysing never makes this path unusable.
    let selected = store
        .select_clone_group_estimate(
            source_run,
            clone_group,
            before.slice_fingerprint().as_bytes(),
            before_variant.fingerprint.as_bytes(),
        )?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "calibration found no saved estimate for this source run, group, artifact, and build variant"
            )
        })?;
    let estimate = &selected.estimate;
    let verified =
        i64::try_from(i128::from(before.observed_bytes) - i128::from(after.observed_bytes))
            .map_err(|_| anyhow::anyhow!("artifact size difference exceeds calibration range"))?;
    let absolute_error = u64::try_from(
        (i128::from(estimate.estimated_refactor_savings_bytes) - i128::from(verified))
            .unsigned_abs(),
    )
    .unwrap_or(u64::MAX);
    #[allow(
        clippy::cast_precision_loss,
        reason = "calibration reports a dimensionless ratio as a floating-point value"
    )]
    let relative_error =
        (verified != 0).then(|| absolute_error as f64 / verified.unsigned_abs() as f64);
    let mut calibration = ArtifactAnalysisSavingsCalibration {
        schema_version: ARTIFACT_ANALYSIS_SAVINGS_CALIBRATION_SCHEMA_VERSION.to_owned(),
        artifact_analysis_id: selected.artifact_analysis_id,
        source_scan_run_id: source_run,
        clone_group_fingerprint: estimate.clone_group_fingerprint,
        source_build_variant_fingerprint: estimate.source_build_variant_fingerprint,
        before_artifact_build_variant_fingerprint: BuildVariantFingerprint::from_bytes(
            before_variant.fingerprint.as_bytes(),
        ),
        after_artifact_fingerprint: after.slice_fingerprint().as_bytes(),
        after_artifact_build_variant_fingerprint: BuildVariantFingerprint::from_bytes(
            after_variant.fingerprint.as_bytes(),
        ),
        estimated_refactor_savings_bytes: estimate.estimated_refactor_savings_bytes,
        verified_savings_bytes: verified,
        absolute_error_bytes: absolute_error,
        relative_error,
        recorded_at: crate::scan::rfc3339_now(),
    };
    // A measurement is the same one however many analyses of the before
    // artifact exist, so it stays on the analysis that first recorded it.
    if let Some(analysis_id) = recorded_analysis(&store, &calibration, before)? {
        calibration.artifact_analysis_id = analysis_id;
    }
    // Recording is idempotent, so taking the measurement again reports the
    // same comparison instead of failing the whole command.
    let record = store.record_artifact_savings_calibration(&calibration)?;
    Ok(Some(CalibrationReport {
        source_run,
        clone_group_fingerprint: clone_group.to_owned(),
        estimated_refactor_savings_bytes: EstimatedRefactorSavingsBytes(
            calibration.estimated_refactor_savings_bytes,
        ),
        verified_savings_bytes: VerifiedSavingsBytes(verified),
        absolute_error_bytes: absolute_error,
        relative_error,
        artifact_analysis_id: calibration.artifact_analysis_id,
        matching_analyses: selected.matching_analyses,
        already_recorded: matches!(record, CalibrationRecord::ReRecorded),
    }))
}

/// The analysis an equal measurement of `before` is already recorded under.
///
/// Equal means the same source group, build variants and after artifact, and
/// a before artifact of the same content: another analysis of that artifact
/// does not make it a different measurement.
fn recorded_analysis(
    store: &Store,
    calibration: &ArtifactAnalysisSavingsCalibration,
    before: &ArtifactIr,
) -> Result<Option<i64>> {
    let group = codehelion_store::fingerprint_hex(calibration.clone_group_fingerprint);
    let recorded = store.artifact_savings_calibrations(calibration.source_scan_run_id, &group)?;
    for row in recorded {
        if row.source_build_variant_fingerprint != calibration.source_build_variant_fingerprint
            || row.before_artifact_build_variant_fingerprint
                != calibration.before_artifact_build_variant_fingerprint
            || row.after_artifact_fingerprint != calibration.after_artifact_fingerprint
            || row.after_artifact_build_variant_fingerprint
                != calibration.after_artifact_build_variant_fingerprint
        {
            continue;
        }
        let same_before = store
            .artifact_analysis_identity(row.artifact_analysis_id)?
            .is_some_and(|identity| {
                identity.content_fingerprint == before.slice_fingerprint().as_bytes()
            });
        if same_before {
            return Ok(Some(row.artifact_analysis_id));
        }
    }
    Ok(None)
}

/// Load a user-supplied build description without running anything from it.
pub(super) fn read_build_variant(
    path: Option<&std::path::Path>,
) -> Result<Option<BuildVariantEvidence>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = read_artifact_input(path, MAX_JSON_DOCUMENT_BYTES, "build variant")?;
    let value = serde_json::from_slice::<serde_json::Value>(&bytes)
        .with_context(|| format!("parsing build variant {} as JSON", path.display()))?;
    let normalized = serde_json::to_vec(&value)
        .with_context(|| format!("normalizing build variant {} as JSON", path.display()))?;
    Ok(Some(BuildVariantEvidence {
        manifest_path: path.display().to_string(),
        fingerprint: codehelion_artifact::ArtifactFingerprint::from_content(
            "artifact-build-variant",
            &normalized,
        ),
    }))
}
