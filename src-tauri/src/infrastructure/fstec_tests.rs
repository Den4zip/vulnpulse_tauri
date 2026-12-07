use std::{
    cell::Cell,
    fs::{self, File},
    io::Write,
    path::Path,
};

use flate2::{write::GzEncoder, Compression};

use super::{
    local_import::{ImportBatch, ImportRecords},
    CatalogRepository,
};
use crate::{
    contracts::CommandErrorCode as Error,
    domain::{CatalogQuery, CatalogSort, LocalImportSource, SortDirection, SourceKind},
};

const RECORD: &str = r#"<vul><identifier>BDU:0000-00001</identifier>
  <name>Демо &amp; тест</name><description><![CDATA[Символ <]]> и &#x3E;</description>
  <publication_date>06.11.2026</publication_date><last_upd_date>2099-11-31</last_upd_date>
  <cvss><vector score="9.3">AV:N/AC:M/Au:N/C:C/I:C/A:C</vector></cvss>
  <identifiers>
    <identifier type="CVE">cve-2099-0001</identifier>
    <identifier type="CVE">invalid</identifier>
    <identifier type="CVE">CVE-2099-0001</identifier>
    <identifier type="OTHER">CVE-2099-0002</identifier>
  </identifiers><vulnerable_software><soft><name>Demo</name></soft></vulnerable_software></vul>"#;

fn document(records: &str) -> String {
    format!(
        r#"﻿<?xml version="1.0" encoding="UTF-8"?>
<!-- synthetic fixture --><vulnerabilities>{records}</vulnerabilities>"#
    )
}

fn file(directory: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    let path = directory.join(name);
    fs::write(&path, contents).unwrap();
    path
}

fn preview(repo: &CatalogRepository, path: &Path) -> ImportBatch {
    let records = ImportRecords::read(LocalImportSource::Fstec, path, || Ok(())).unwrap();
    repo.preview_import(records, || Ok(())).unwrap()
}

#[test]
fn xml_and_gzip_have_the_same_revision_and_preserve_source_fields() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("catalog.sqlite3");
    let xml = document(RECORD);
    let xml_file = file(directory.path(), "Выгрузка.XML", &xml);
    let gz = directory.path().join("Выгрузка.XML.GZ");
    let mut gzip = GzEncoder::new(File::create(&gz).unwrap(), Compression::default());
    // The XML layer must read a UTF-8 character split between gzip members.
    let split = xml.find("Демо").unwrap() + 1;
    gzip.write_all(&xml.as_bytes()[..split]).unwrap();
    let mut gzip = GzEncoder::new(gzip.finish().unwrap(), Compression::default());
    gzip.write_all(&xml.as_bytes()[split..]).unwrap();
    gzip.finish().unwrap();

    let mut repo = CatalogRepository::open(&database).unwrap();
    let mut batch = preview(&repo, &xml_file);
    assert_eq!(batch.summary.new_records, 1);
    assert_eq!(batch.summary.warnings, 2);
    assert!(repo.detail("BDU:0000-00001").unwrap().is_none());
    let imported_at = repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
    drop(repo);

    let repo = CatalogRepository::open(&database).unwrap();
    let detail = repo.detail("BDU:0000-00001").unwrap().unwrap();
    assert_eq!(detail.entry.title, "Демо & тест");
    assert_eq!(detail.description, "Символ < и >");
    assert_eq!(detail.published_at.as_deref(), Some("2026-11-06"));
    assert_eq!(detail.entry.updated_at, None);
    assert_eq!(detail.aliases, ["CVE-2099-0001"]);
    assert!(matches!(detail.records[0].kind, SourceKind::Fstec));
    assert_eq!(detail.records[0].cvss, Some(93));
    assert_eq!(detail.records[0].cvss_version.as_deref(), Some("2.0"));
    assert_eq!(
        detail.records[0].cvss_vector.as_deref(),
        Some("AV:N/AC:M/Au:N/C:C/I:C/A:C")
    );
    assert_eq!(detail.records[0].retrieved_at, imported_at);
    assert_eq!(
        repo.last_import_at(LocalImportSource::Fstec).unwrap(),
        Some(imported_at)
    );
    assert_eq!(repo.last_import_at(LocalImportSource::Osv).unwrap(), None);
    let stored = repo
        .0
        .query_row("SELECT payload FROM fstec_revisions", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap();
    assert_eq!(stored, RECORD);
    assert_eq!(preview(&repo, &gz).summary.unchanged, 1);
    let query = CatalogQuery {
        search: "cve-2099-0001".into(),
        severity: None,
        source: Some(SourceKind::Fstec),
        kev: None,
        sort_by: CatalogSort::Updated,
        direction: SortDirection::Desc,
        page: 1,
        page_size: 10,
    };
    assert_eq!(repo.query(&query).unwrap().filtered_total, 1);

    let mut truncated = fs::read(&gz).unwrap();
    truncated.truncate(truncated.len() - 4);
    fs::write(&gz, truncated).unwrap();
    assert_eq!(
        ImportRecords::read(LocalImportSource::Fstec, &gz, || Ok(())).err(),
        Some(Error::InvalidFstec)
    );
}

#[test]
fn merges_sources_by_alias_keeps_cvss_provenance_and_records_field_conflicts() {
    let directory = tempfile::tempdir().unwrap();
    let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
    let osv = file(
        directory.path(),
        "feed.json",
        r#"[{"id":"GHSA-DEMO-1","modified":"2025-01-01T00:00:00Z",
              "aliases":["CVE-2099-0001"],"summary":"OSV title",
              "severity":[{"type":"CVSS_V3",
                "score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]"#,
    );
    let records = ImportRecords::read(LocalImportSource::Osv, &osv, || Ok(())).unwrap();
    let mut batch = repo.preview_import(records, || Ok(())).unwrap();
    repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();

    let fstec = file(directory.path(), "export.xml", &document(RECORD));
    let mut batch = preview(&repo, &fstec);
    assert_eq!(batch.summary.new_records, 1);
    repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();

    let detail = repo.detail("GHSA-DEMO-1").unwrap().unwrap();
    assert_eq!(detail.entry.title, "Демо & тест");
    assert_eq!(detail.entry.cvss, Some(98));
    assert_eq!(detail.records.len(), 2);
    assert!(detail.aliases.contains(&"BDU:0000-00001".into()));
    assert!(detail.aliases.contains(&"CVE-2099-0001".into()));
    assert!(detail
        .records
        .iter()
        .any(|record| record.kind == SourceKind::Osv && record.cvss == Some(98)));
    assert!(detail
        .records
        .iter()
        .any(|record| record.kind == SourceKind::Fstec && record.cvss == Some(93)));
    assert!(detail
        .conflicts
        .iter()
        .any(|conflict| conflict.field == "title"
            && conflict.primary_kind == SourceKind::Osv
            && conflict.incoming_kind == SourceKind::Fstec));
    assert_eq!(
        repo.detail("BDU:0000-00001").unwrap().unwrap().entry.id,
        "GHSA-DEMO-1"
    );
}

#[test]
fn conflicts_and_cancelled_changes_leave_fstec_and_osv_history_intact() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("catalog.sqlite3");
    let mut repo = CatalogRepository::open(&database).unwrap();
    let osv = file(
        directory.path(),
        "feed.json",
        r#"[
      {"id":"OSV-1","modified":"2025-01-01T00:00:00Z","aliases":["CVE-2099-0001"]},
      {"id":"BDU:0000-00002","modified":"2025-01-01T00:00:00Z"}
    ]"#,
    );
    let records = ImportRecords::read(LocalImportSource::Osv, &osv, || Ok(())).unwrap();
    let mut batch = repo.preview_import(records, || Ok(())).unwrap();
    let last_osv = repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
    drop(repo);

    let mut repo = CatalogRepository::open(&database).unwrap();
    assert_eq!(
        repo.last_import_at(LocalImportSource::Osv).unwrap(),
        Some(last_osv)
    );
    let initial = file(directory.path(), "initial.xml", &document(RECORD));
    let mut batch = preview(&repo, &initial);
    let last_fstec = repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
    let altered = RECORD.replace("Демо", "Обновление");
    let colliding = RECORD.replace("BDU:0000-00001", "BDU:0000-00002");
    let conflict = file(
        directory.path(),
        "conflict.xml",
        &document(&format!("{altered}{colliding}")),
    );
    assert_eq!(
        preview(&repo, &conflict).summary.conflict_ids,
        ["BDU:0000-00001", "BDU:0000-00002"]
    );
    let newer = altered.replace("2099-11-31", "07.11.2026");
    let update = file(
        directory.path(),
        "update.xml",
        &document(&format!("{newer}{colliding}")),
    );
    let mut batch = preview(&repo, &update);
    assert_eq!(batch.summary.updates, 1);
    assert_eq!(batch.summary.conflicts, 1);
    assert_eq!(
        repo.apply_import(&mut batch, || Ok(()), || Err(Error::ImportCancelled)),
        Err(Error::ImportCancelled)
    );
    assert_eq!(
        repo.detail("BDU:0000-00001").unwrap().unwrap().entry.title,
        "Демо & тест"
    );
    repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        repo.detail("BDU:0000-00001").unwrap().unwrap().entry.title,
        "Обновление & тест"
    );
    assert_eq!(
        repo.last_import_at(LocalImportSource::Fstec).unwrap(),
        Some(last_fstec)
    );
    assert!(matches!(
        repo.detail("BDU:0000-00002").unwrap().unwrap().records[0].kind,
        SourceKind::Osv
    ));
    assert_eq!(
        repo.detail("OSV-1").unwrap().unwrap().aliases,
        ["BDU:0000-00001", "CVE-2099-0001"]
    );
}

#[test]
fn rejects_invalid_documents_duplicates_depth_and_oversized_events() {
    let directory = tempfile::tempdir().unwrap();
    let valid = document(RECORD);
    let large = RECORD.replace("Символ <", &"a".repeat(2 * 1024 * 1024));
    let deep = format!("{}{}", "<deep>".repeat(33), "</deep>".repeat(33));
    let too_deep = RECORD.replace("<name>Demo</name>", &deep);
    for (xml, expected) in [
        (
            format!("<!DOCTYPE vulnerabilities>{valid}"),
            Error::InvalidFstec,
        ),
        (
            valid.replace("Демо &amp;", "Демо &external;"),
            Error::InvalidFstec,
        ),
        (
            valid.replace("Демо &amp;", "Демо &#0;"),
            Error::InvalidFstec,
        ),
        (valid.replace("UTF-8", "windows-1251"), Error::InvalidFstec),
        (valid.replace("</vulnerabilities>", ""), Error::InvalidFstec),
        (valid.replace("</vul>", "</error>"), Error::InvalidFstec),
        (format!("{valid}<vulnerabilities/>"), Error::InvalidFstec),
        (document(""), Error::InvalidFstec),
        (
            document(&format!("{RECORD}{RECORD}")),
            Error::DuplicateFstecId,
        ),
        (document(&too_deep), Error::FstecLimit),
        (document(&large), Error::FstecLimit),
    ] {
        let path = file(directory.path(), "invalid.xml", &xml);
        assert_eq!(
            ImportRecords::read(LocalImportSource::Fstec, &path, || Ok(())).err(),
            Some(expected)
        );
    }

    let path = file(directory.path(), "feed.xml", &valid);
    let calls = Cell::new(0);
    let cancelled = ImportRecords::read(LocalImportSource::Fstec, &path, || {
        calls.set(calls.get() + 1);
        if calls.get() > 10 {
            Err(Error::ImportCancelled)
        } else {
            Ok(())
        }
    });
    assert_eq!(cancelled.err(), Some(Error::ImportCancelled));
}

#[test]
#[ignore = "requires a local public BDU export path in VULNPULSE_FSTEC_FIXTURE"]
fn imports_a_full_fstec_export_into_a_temporary_catalog() {
    let path = std::env::var_os("VULNPULSE_FSTEC_FIXTURE").expect("set a local XML or XML.GZ path");
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("catalog.sqlite3");
    let mut repo = CatalogRepository::open(&database).unwrap();
    let start = std::time::Instant::now();
    let mut batch = preview(&repo, Path::new(&path));
    let count = batch.summary.new_records;
    let warnings = batch.summary.warnings;
    assert!(count > 0);
    let preview_time = start.elapsed();
    let imported_at = repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
    let elapsed = start.elapsed();
    drop(repo);
    let repo = CatalogRepository::open(&database).unwrap();
    let query = CatalogQuery {
        search: String::new(),
        severity: None,
        source: Some(SourceKind::Fstec),
        kev: None,
        sort_by: CatalogSort::Updated,
        direction: SortDirection::Desc,
        page: 1,
        page_size: 10,
    };
    assert_eq!(repo.query(&query).unwrap().filtered_total, count);
    assert_eq!(
        repo.last_import_at(LocalImportSource::Fstec).unwrap(),
        Some(imported_at)
    );
    eprintln!("Imported {count} BDU records with {warnings} warnings in {elapsed:?} (preview {preview_time:?})");
}
