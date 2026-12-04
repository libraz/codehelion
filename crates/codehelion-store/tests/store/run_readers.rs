use super::*;

/// Every result one run-scoped reader can return, reduced to whether it read.
#[allow(clippy::too_many_lines)]
fn every_reader(store: &Store, run_id: i64) -> Vec<(&'static str, Result<(), StoreError>)> {
    let group = group_fp(1).to_hex();
    vec![
        ("run_tree", store.run_tree(run_id).map(drop)),
        (
            "run_language_counts",
            store.run_language_counts(run_id).map(drop),
        ),
        ("run_invocation", store.run_invocation(run_id).map(drop)),
        ("run_origin", store.run_origin(run_id).map(drop)),
        (
            "preceding_compatible_run",
            store.preceding_compatible_run(run_id).map(drop),
        ),
        (
            "run_group_snapshots",
            store.run_group_snapshots(run_id).map(drop),
        ),
        (
            "run_group_ranked_down",
            store.run_group_ranked_down(run_id).map(drop),
        ),
        ("run_near_misses", store.run_near_misses(run_id).map(drop)),
        ("run_groups", store.run_groups(run_id).map(drop)),
        (
            "run_holds_group",
            store.run_holds_group(run_id, &group).map(drop),
        ),
        (
            "run_group_priority",
            store.run_group_priority(run_id, &group).map(drop),
        ),
        ("run_summary_row", store.run_summary_row(run_id).map(drop)),
        ("run_findings", store.run_findings(run_id).map(drop)),
        (
            "run_group_origins",
            store.run_group_origins(run_id).map(drop),
        ),
        (
            "run_group_fingerprints",
            store.run_group_fingerprints(run_id).map(drop),
        ),
        (
            "run_top_group_fingerprints",
            store.run_top_group_fingerprints(run_id, 5).map(drop),
        ),
        ("source_units", store.source_units(run_id).map(drop)),
        (
            "source_clone_fragments",
            store.source_clone_fragments(run_id).map(drop),
        ),
        (
            "source_resolved_symbols",
            store.source_resolved_symbols(run_id).map(drop),
        ),
        (
            "source_resolved_calls",
            store.source_resolved_calls(run_id).map(drop),
        ),
        (
            "source_instantiations",
            store.source_instantiations(run_id).map(drop),
        ),
        (
            "run_compiler_helpers",
            store.run_compiler_helpers(run_id).map(drop),
        ),
        (
            "run_compiler_units",
            store.run_compiler_units(run_id).map(drop),
        ),
        (
            "run_compiler_coverage",
            store.run_compiler_coverage(run_id).map(drop),
        ),
        (
            "instantiation_family",
            store.instantiation_family(run_id, "key").map(drop),
        ),
        (
            "seam_run_for_scan",
            store.seam_run_for_scan("/repo", run_id).map(drop),
        ),
        (
            "run_finding_locations",
            store.run_finding_locations(run_id).map(drop),
        ),
        (
            "clone_group_type",
            store.clone_group_type(run_id, &group).map(drop),
        ),
        (
            "select_clone_group_estimate",
            store
                .select_clone_group_estimate(run_id, &group, [0; 16], [0; 16])
                .map(drop),
        ),
        (
            "clone_group_savings",
            store.clone_group_savings(run_id, &group).map(drop),
        ),
        (
            "clone_group_savings_for_run",
            store.clone_group_savings_for_run(run_id).map(drop),
        ),
        (
            "artifact_savings_calibrations",
            store
                .artifact_savings_calibrations(run_id, &group)
                .map(drop),
        ),
        (
            "artifact_savings_calibrations_for_run",
            store
                .artifact_savings_calibrations_for_run(run_id)
                .map(drop),
        ),
    ]
}

/// A partition still being assembled holds rows of its own, yet no reader
/// hands any of them out: each one names the run as not completed, and an
/// absent id as not found, before reading anything.
#[test]
fn every_run_reader_refuses_a_run_that_has_not_completed() {
    let variant = BuildVariant::structural(LanguageSelection::default(), Language::C);
    let detectors = detector_versions();
    let mut store = Store::open_in_memory().unwrap();
    let completed = store
        .record_snapshot(&sample_snapshot(&variant, &detectors))
        .unwrap();
    let mut newer = sample_snapshot(&variant, &detectors);
    newer.started_at = "2026-07-25T00:00:00Z";
    let running = store.record_snapshot_part(&newer).unwrap();

    for (reader, result) in every_reader(&store, running) {
        assert!(
            matches!(result, Err(StoreError::RunNotCompleted { run_id }) if run_id == running),
            "{reader} read a running partition: {result:?}"
        );
    }
    assert!(matches!(
        store.run_summary(running),
        Err(StoreError::RunNotCompleted { run_id }) if run_id == running
    ));

    let absent = running + 100;
    for (reader, result) in every_reader(&store, absent) {
        assert!(
            matches!(result, Err(StoreError::RunNotFound { run_id }) if run_id == absent),
            "{reader} answered for an absent run: {result:?}"
        );
    }
    assert!(store.run_summary(absent).unwrap().is_none());

    for (reader, result) in every_reader(&store, completed) {
        assert!(
            result.is_ok(),
            "{reader} refused a completed run: {result:?}"
        );
    }
    assert_eq!(store.run_groups(completed).unwrap().len(), 1);
}

/// Reuse comparison reads its predecessor's tree; a completed predecessor
/// still answers once a newer partition is staged beside it.
#[test]
fn a_completed_predecessor_is_still_compared_while_a_newer_partition_runs() {
    let variant = BuildVariant::structural(LanguageSelection::default(), Language::C);
    let detectors = detector_versions();
    let mut store = Store::open_in_memory().unwrap();
    let first = store
        .record_snapshot(&sample_snapshot(&variant, &detectors))
        .unwrap();
    let mut second = sample_snapshot(&variant, &detectors);
    second.started_at = "2026-07-25T00:00:00Z";
    let second = store.record_snapshot(&second).unwrap();
    let mut staged = sample_snapshot(&variant, &detectors);
    staged.started_at = "2026-07-26T00:00:00Z";
    store.record_snapshot_part(&staged).unwrap();

    assert_eq!(store.preceding_compatible_run(second).unwrap(), Some(first));
    assert!(!store.run_tree(first).unwrap().is_empty());
}
