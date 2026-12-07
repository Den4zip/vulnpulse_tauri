use std::fs;

use super::{
    local_import::{ImportBatch, ImportRecords},
    CatalogRepository,
};
use crate::{
    contracts::CommandErrorCode as Error,
    domain::{CatalogQuery, CatalogSort, LocalImportSource, SortDirection, SourceKind},
};

fn fixture(directory: &std::path::Path, records: serde_json::Value) -> ImportRecords {
    let path = directory.join("feed.json");
    fs::write(&path, records.to_string()).unwrap();
    ImportRecords::read(LocalImportSource::Osv, &path, || Ok(())).unwrap()
}

fn preview(repo: &CatalogRepository, records: ImportRecords) -> ImportBatch {
    repo.preview_import(records, || Ok(())).unwrap()
}

#[test]
fn publishes_revisions_and_aliases_across_reopen_with_idempotent_retries() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("catalog.sqlite3");
    let mut repo = CatalogRepository::open(&path).unwrap();
    let initial = serde_json::json!({"id":"OSV-DEMO-1", "modified":"2025-01-01T00:00:00Z",
        "published":"2024-01-01T00:00:00Z", "aliases":["CVE-2099-0001"], "summary":"First"});
    let mut staged = preview(&repo, fixture(directory.path(), initial.clone()));
    assert_eq!(staged.summary.new_records, 1);
    assert!(repo.detail("OSV-DEMO-1").unwrap().is_none());
    let first_import = repo
        .apply_import(&mut staged, || Ok(()), || Ok(()))
        .unwrap();
    let mut repeated = preview(&repo, fixture(directory.path(), initial.clone()));
    assert_eq!(repeated.summary.unchanged, 1);
    repo.apply_import(&mut repeated, || Ok(()), || Ok(()))
        .unwrap();
    assert_eq!(
        repo.detail("OSV-DEMO-1").unwrap().unwrap().records[0].retrieved_at,
        first_import
    );

    let mut changed = initial.clone();
    changed["summary"] = "Second".into();
    assert_eq!(
        preview(&repo, fixture(directory.path(), changed.clone()))
            .summary
            .conflicts,
        1
    );
    changed["modified"] = "2025-01-01T00:00:00.1Z".into();
    changed["withdrawn"] = "2025-01-01T00:00:00.1Z".into();
    changed["aliases"] = serde_json::json!(["CVE-2099-0002"]);
    let mut staged = preview(&repo, fixture(directory.path(), changed));
    assert_eq!(staged.summary.updates, 1);
    let last = repo
        .apply_import(&mut staged, || Ok(()), || Ok(()))
        .unwrap();
    drop(repo);

    let repo = CatalogRepository::open(&path).unwrap();
    let detail = repo.detail("OSV-DEMO-1").unwrap().unwrap();
    assert_eq!(detail.entry.title, "Second");
    assert_eq!(
        detail.withdrawn_at.as_deref(),
        Some("2025-01-01T00:00:00.100000000Z")
    );
    assert_eq!(detail.aliases, ["CVE-2099-0002"]);
    assert_eq!(detail.records[0].retrieved_at, last);
    assert_eq!(
        repo.last_import_at(LocalImportSource::Osv).unwrap(),
        Some(last)
    );
    assert_eq!(
        repo.0
            .query_row("SELECT count(*) FROM osv_revisions", [], |row| row
                .get::<_, u32>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        preview(&repo, fixture(directory.path(), initial))
            .summary
            .conflicts,
        1
    );
    let query = |search: &str| CatalogQuery {
        search: search.into(),
        severity: None,
        source: Some(SourceKind::Osv),
        kev: None,
        sort_by: CatalogSort::Updated,
        direction: SortDirection::Desc,
        page: 1,
        page_size: 10,
    };
    assert_eq!(
        repo.query(&query("cve-2099-0002")).unwrap().filtered_total,
        1
    );
    assert_eq!(
        repo.query(&query("cve-2099-0001")).unwrap().filtered_total,
        0
    );
}

#[test]
fn cancellation_and_changed_preview_roll_back_every_write() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("catalog.sqlite3");
    let mut repo = CatalogRepository::open(&path).unwrap();
    let second = serde_json::json!({"id":"OSV-2", "modified":"2025-01-01T00:00:00Z"});
    let batch = serde_json::json!([
        {"id":"OSV-1", "modified":"2025-01-01T00:00:00Z"}, second.clone()
    ]);
    let mut staged = preview(&repo, fixture(directory.path(), batch));
    assert_eq!(
        repo.apply_import(&mut staged, || Ok(()), || Err(Error::ImportCancelled)),
        Err(Error::ImportCancelled)
    );
    assert!(repo.detail("OSV-1").unwrap().is_none());
    assert!(repo.detail("OSV-2").unwrap().is_none());
    assert_eq!(repo.last_import_at(LocalImportSource::Osv).unwrap(), None);

    let mut concurrent = CatalogRepository::open(&path).unwrap();
    let mut other = preview(&concurrent, fixture(directory.path(), second));
    let success = concurrent
        .apply_import(&mut other, || Ok(()), || Ok(()))
        .unwrap();
    assert_eq!(
        repo.apply_import(&mut staged, || Ok(()), || Ok(())),
        Err(Error::ImportChanged)
    );
    assert!(repo.detail("OSV-1").unwrap().is_none());
    assert_eq!(
        repo.last_import_at(LocalImportSource::Osv).unwrap(),
        Some(success)
    );
}

#[test]
fn skipping_conflicts_preserves_the_existing_record_and_last_full_import() {
    let directory = tempfile::tempdir().unwrap();
    let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
    let mut staged = preview(
        &repo,
        fixture(
            directory.path(),
            serde_json::json!({
                "id":"OSV-1", "modified":"2025-01-01T00:00:00Z", "summary":"Existing"
            }),
        ),
    );
    let full = repo
        .apply_import(&mut staged, || Ok(()), || Ok(()))
        .unwrap();
    let batch = fixture(
        directory.path(),
        serde_json::json!([
            {"id":"OSV-1", "modified":"2025-01-01T00:00:00Z", "summary":"Conflicting"},
            {"id":"OSV-2", "modified":"2025-01-01T00:00:00Z"}
        ]),
    );
    let mut staged = preview(&repo, batch);
    assert_eq!(staged.summary.conflict_ids, ["OSV-1"]);
    assert_eq!(staged.summary.new_records, 1);
    repo.apply_import(&mut staged, || Ok(()), || Ok(()))
        .unwrap();
    assert_eq!(
        repo.detail("OSV-1").unwrap().unwrap().entry.title,
        "Existing"
    );
    assert!(repo.detail("OSV-2").unwrap().is_some());
    assert_eq!(
        repo.last_import_at(LocalImportSource::Osv).unwrap(),
        Some(full)
    );
}
