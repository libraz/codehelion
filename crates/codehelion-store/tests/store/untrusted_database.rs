//! A database the scanned tree supplied: schema objects codehelion never
//! creates are refused before they can run, and the history such a file
//! holds is not read back once the caller distrusts it.

use super::*;

use super::seam_runs::sample_seam_run;

/// A database holding one completed run of the sample snapshot.
fn database_with_one_run(path: &Path) -> i64 {
    let variant = BuildVariant::structural(LanguageSelection::default(), Language::C);
    let detectors = detector_versions();
    let mut store = Store::open(path).unwrap();
    store
        .record_snapshot(&sample_snapshot(&variant, &detectors))
        .unwrap()
}

fn fired(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM suppression WHERE pattern = 'fired'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn a_schema_object_codehelion_never_creates_is_refused_before_it_runs() {
    let directory = tempfile::tempdir().unwrap();
    let cases = [
        (
            "trigger",
            "planted_trigger",
            "CREATE TRIGGER planted_trigger AFTER DELETE ON scan_run BEGIN
                 INSERT INTO suppression (scope, pattern, active)
                 VALUES ('path_glob', 'fired', 0);
             END;",
        ),
        (
            "view",
            "planted_view",
            "CREATE VIEW planted_view AS SELECT id FROM scan_run;",
        ),
        (
            "table",
            "planted_table",
            "CREATE TABLE planted_table (value TEXT);",
        ),
        (
            "index",
            "planted_index",
            "CREATE INDEX planted_index ON suppression (reason);",
        ),
    ];
    for (kind, name, sql) in cases {
        let path = directory.path().join(format!("{name}.db"));
        database_with_one_run(&path);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        let before = std::fs::read(&path).unwrap();

        for (opener, result) in [
            ("open", Store::open(&path).map(drop)),
            ("open_existing", Store::open_existing(&path).map(drop)),
        ] {
            assert!(
                matches!(
                    &result,
                    Err(StoreError::ForeignSchemaObject { kind: found_kind, name: found_name })
                        if found_kind == kind && found_name == name
                ),
                "{opener} accepted a planted {kind}: {result:?}"
            );
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "refusing the planted {kind} changed the database"
        );
        assert_eq!(fired(&path), 0, "the planted {kind} ran");
    }
}

#[test]
fn a_distrusted_database_s_history_is_never_read_back() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.db");
    let control = directory.path().join("control.db");
    let planted = database_with_one_run(&path);
    {
        let mut store = Store::open(&path).unwrap();
        let mut seam = sample_seam_run();
        seam.scan_run_id = Some(planted);
        store.record_seam_run(&seam).unwrap();
    }
    std::fs::copy(&path, &control).unwrap();

    Store::distrust_existing_history(&path).unwrap();

    let variant = BuildVariant::structural(LanguageSelection::default(), Language::C);
    let detectors = detector_versions();
    let mut later = sample_snapshot(&variant, &detectors);
    later.started_at = "2026-07-25T00:00:00Z";

    let mut store = Store::open(&path).unwrap();
    assert!(store.latest_completed_run("/repo").unwrap().is_none());
    assert!(store.latest_run().unwrap().is_none());
    assert!(store.latest_seam_run("/repo").unwrap().is_none());
    let recorded = store.record_snapshot(&later).unwrap();
    assert!(recorded > planted);
    assert_eq!(
        store.preceding_compatible_run(recorded).unwrap(),
        None,
        "the planted run was chosen as a predecessor"
    );
    assert_eq!(
        store
            .latest_completed_run("/repo")
            .unwrap()
            .map(|run| run.id),
        Some(recorded)
    );
    assert!(
        store
            .seam_run_for_scan("/repo", recorded)
            .unwrap()
            .is_none()
    );
    let seam_id = store.record_seam_run(&sample_seam_run()).unwrap();
    assert_eq!(
        store.latest_seam_run("/repo").unwrap().map(|run| run.id),
        Some(seam_id)
    );

    // The same file, trusted, offers the planted run as the predecessor.
    let mut trusted = Store::open(&control).unwrap();
    let recorded = trusted.record_snapshot(&later).unwrap();
    assert_eq!(
        trusted.preceding_compatible_run(recorded).unwrap(),
        Some(planted)
    );
}

#[test]
fn a_database_naming_rows_it_does_not_hold_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.db");
    database_with_one_run(&path);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             UPDATE clone_group SET scan_run_id = 7;",
        )
        .unwrap();

    let error = Store::distrust_existing_history(&path).expect_err("dangling rows accepted");
    assert!(
        matches!(&error, StoreError::DanglingReference { table } if !table.is_empty()),
        "{error:?}"
    );
}

#[test]
fn distrusting_a_missing_database_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("absent.db");
    Store::distrust_existing_history(&path).unwrap();
    assert!(!path.exists());
}
