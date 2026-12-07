use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::{
    format_description::well_known::Rfc3339, macros::format_description, Date, OffsetDateTime,
    UtcOffset,
};

use crate::{
    contracts::{CisaSummaryDto, CommandErrorCode as Error},
    domain::valid_cve_id,
};

use super::{
    observation::{remove_source_record, save_observation, Observation},
    osv::timestamp,
    CatalogRepository,
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    id: i64,
    pub etag: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Feed {
    catalog_version: String,
    date_released: String,
    count: usize,
    vulnerabilities: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    #[serde(rename = "cveID")]
    id: String,
    vendor_project: String,
    product: String,
    vulnerability_name: String,
    short_description: String,
    required_action: String,
    date_added: String,
    due_date: String,
}

pub(crate) struct Snapshot {
    feed: Feed,
    released_at: String,
    raw: String,
}

impl Snapshot {
    pub fn parse(bytes: Vec<u8>, check: impl Fn() -> Result<(), Error>) -> Result<Self, Error> {
        let raw = String::from_utf8(bytes).map_err(|_| Error::InvalidCisaFeed)?;
        let feed: Feed = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|_| Error::InvalidCisaFeed)?;
        let released = OffsetDateTime::parse(&feed.date_released, &Rfc3339)
            .map_err(|_| Error::InvalidCisaFeed)?;
        let released_at =
            timestamp(released.to_offset(UtcOffset::UTC)).map_err(|_| Error::InvalidCisaFeed)?;
        if feed.count == 0
            || feed.count > 20_000
            || feed.count != feed.vulnerabilities.len()
            || !valid_text(&feed.catalog_version, 96)
        {
            return Err(Error::InvalidCisaFeed);
        }
        let mut ids = HashSet::with_capacity(feed.count);
        for record in &feed.vulnerabilities {
            check()?;
            if !valid_cve_id(&record.id)
                || !ids.insert(&record.id)
                || !valid_text(&record.vendor_project, 4096)
                || !valid_text(&record.product, 4096)
                || !valid_text(&record.vulnerability_name, 4096)
                || !valid_text(&record.short_description, 65536)
                || !valid_text(&record.required_action, 65536)
                || !valid_date(&record.date_added)
                || !valid_date(&record.due_date)
            {
                return Err(Error::InvalidCisaFeed);
            }
        }
        Ok(Self {
            feed,
            released_at,
            raw,
        })
    }

    pub fn count(&self) -> u32 {
        self.feed.count as u32
    }
}

fn valid_text(value: &str, limit: usize) -> bool {
    value.len() <= limit && !value.trim().is_empty() && !value.contains('\0')
}

fn valid_date(value: &str) -> bool {
    value.len() == 10 && Date::parse(value, format_description!("[year]-[month]-[day]")).is_ok()
}

fn cursor(connection: &Connection) -> rusqlite::Result<Option<Cursor>> {
    connection
        .query_row(
            "SELECT snapshot_id, etag FROM cisa_kev_state WHERE id=1",
            [],
            |row| {
                Ok(Cursor {
                    id: row.get(0)?,
                    etag: row.get(1)?,
                })
            },
        )
        .optional()
}

impl CatalogRepository {
    pub fn cisa_cursor(&self) -> Result<Option<Cursor>, Error> {
        Ok(cursor(&self.0)?)
    }

    pub fn cisa_summary(&self) -> Result<Option<CisaSummaryDto>, Error> {
        Ok(self
            .0
            .query_row(
                "SELECT s.version, s.released_at, k.checked_at, s.record_count
             FROM cisa_kev_state k JOIN cisa_kev_snapshots s ON s.id=k.snapshot_id WHERE k.id=1",
                [],
                |row| {
                    Ok(CisaSummaryDto {
                        version: row.get(0)?,
                        released_at: row.get(1)?,
                        checked_at: row.get(2)?,
                        count: row.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn publish_cisa(
        &mut self,
        previous: Option<&Cursor>,
        snapshot: Option<(Snapshot, Option<String>)>,
        advance: impl Fn() -> Result<(), Error>,
        commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if cursor(&tx)?.as_ref() != previous {
            return Err(Error::ImportChanged);
        }
        let now = timestamp(OffsetDateTime::now_utc()).map_err(|_| Error::Unavailable)?;
        if let Some((snapshot, etag)) = snapshot {
            if let Some(previous) = previous {
                let released: String = tx.query_row(
                    "SELECT released_at FROM cisa_kev_snapshots WHERE id=?1",
                    [previous.id],
                    |row| row.get(0),
                )?;
                if snapshot.released_at < released {
                    return Err(Error::StaleCisaFeed);
                }
            }
            let digest = format!("{:x}", Sha256::digest(snapshot.raw.as_bytes()));
            let saved = tx
                .query_row(
                    "SELECT id FROM cisa_kev_snapshots WHERE digest=?1",
                    [&digest],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            let id = match saved {
                Some(id) if previous.is_some_and(|previous| previous.id == id) => id,
                Some(_) => return Err(Error::StaleCisaFeed),
                None => {
                    write_records(&tx, &snapshot.feed.vulnerabilities, &now, advance)?;
                    tx.execute(
                        "INSERT INTO cisa_kev_snapshots (version,released_at,record_count,digest,payload)
                         VALUES (?1,?2,?3,?4,?5)",
                        params![snapshot.feed.catalog_version, snapshot.released_at, snapshot.feed.count, digest, snapshot.raw],
                    )?;
                    tx.last_insert_rowid()
                }
            };
            tx.execute(
                "INSERT INTO cisa_kev_state (id,snapshot_id,checked_at,etag) VALUES (1,?1,?2,?3)
                 ON CONFLICT(id) DO UPDATE SET snapshot_id=excluded.snapshot_id, checked_at=excluded.checked_at, etag=excluded.etag",
                params![id, now, etag],
            )?;
        } else if previous
            .and_then(|previous| previous.etag.as_ref())
            .is_some()
        {
            tx.execute("UPDATE cisa_kev_state SET checked_at=?1 WHERE id=1", [&now])?;
        } else {
            return Err(Error::FeedUnavailable);
        }
        commit()?;
        tx.commit()?;
        Ok(())
    }
}

fn write_records(
    tx: &Connection,
    records: &[Record],
    now: &str,
    advance: impl Fn() -> Result<(), Error>,
) -> Result<(), Error> {
    tx.execute_batch("CREATE TEMP TABLE incoming_kev (id TEXT PRIMARY KEY) STRICT")?;
    let mut insert_id = tx.prepare("INSERT INTO incoming_kev VALUES (?1)")?;
    for record in records {
        advance()?;
        insert_id.execute([&record.id])?;
        save_observation(
            tx,
            Observation {
                kind: crate::domain::SourceKind::CisaKev,
                reference: &record.id,
                aliases: &[],
                title: &record.vulnerability_name,
                description: &record.short_description,
                published_at: Some(&record.date_added),
                modified_at: None,
                withdrawn_at: None,
                retrieved_at: now,
                severity: crate::domain::Severity::Unknown,
                cvss: None,
                cvss_version: None,
                cvss_vector: None,
            },
        )?;
    }
    drop(insert_id);
    let obsolete = tx
        .prepare(
            "SELECT reference FROM catalog_source_records
             WHERE kind='cisa_kev' AND reference NOT IN (SELECT id FROM incoming_kev)",
        )?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for reference in obsolete {
        remove_source_record(tx, crate::domain::SourceKind::CisaKev, &reference)?;
    }
    tx.execute_batch("DROP TABLE incoming_kev")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{CatalogQuery, CatalogSort, LocalImportSource, SortDirection, SourceKind},
        infrastructure::{
            feed_http::{FeedEndpoint, FeedHttp, FeedResponse},
            local_import::ImportRecords,
        },
    };
    use serde_json::{json, Value};
    use tokio::sync::watch;

    fn record(id: &str) -> Value {
        json!({"cveID": id, "vendorProject":"Example", "product":"Example product",
            "vulnerabilityName":"Описание CISA", "shortDescription":"Описание записи",
            "requiredAction":"Обновить", "dateAdded":"2026-01-01", "dueDate":"2026-01-21",
            "futureField":"preserved in the original payload"})
    }

    fn feed(released: &str, records: Vec<Value>) -> Value {
        json!({"catalogVersion":"2026.01.01", "dateReleased":released, "count":records.len(),
            "vulnerabilities":records})
    }

    fn parse(payload: Value) -> Result<Snapshot, Error> {
        Snapshot::parse(serde_json::to_vec(&payload).unwrap(), || Ok(()))
    }

    #[test]
    fn rejects_truncated_duplicate_or_inconsistent_feeds() {
        let timestamp = "2026-01-01T00:00:00.000Z";
        let item = record("CVE-2099-0001");
        for payload in [
            feed(timestamp, vec![]),
            feed(timestamp, vec![item.clone(), item]),
            feed(timestamp, vec![record("CVE-2099-abc")]),
            feed("invalid date", vec![record("CVE-2099-0001")]),
        ] {
            assert_eq!(parse(payload).err(), Some(Error::InvalidCisaFeed));
        }
        assert_eq!(
            Snapshot::parse(b"{\"count\":".to_vec(), || Ok(())).err(),
            Some(Error::InvalidCisaFeed)
        );
        let mut invalid = feed(timestamp, vec![record("CVE-2099-0001")]);
        invalid["count"] = 2.into();
        assert_eq!(parse(invalid).err(), Some(Error::InvalidCisaFeed));
    }

    #[test]
    fn publishes_atomically_and_preserves_local_cards_and_previous_payloads() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("catalog.sqlite3");
        let mut repo = CatalogRepository::open(&database).unwrap();
        let new = || parse(feed("2026-01-02T00:00:00Z", vec![record("CVE-2099-0001")])).unwrap();
        assert_eq!(
            repo.publish_cisa(None, None, || Ok(()), || Ok(())),
            Err(Error::FeedUnavailable)
        );
        assert_eq!(
            repo.publish_cisa(
                None,
                Some((new(), Some("\"one\"".into()))),
                || Ok(()),
                || Err(Error::ImportCancelled)
            ),
            Err(Error::ImportCancelled)
        );
        assert!(repo.detail("CVE-2099-0001").unwrap().is_none());
        assert!(repo.cisa_summary().unwrap().is_none());
        repo.publish_cisa(
            None,
            Some((new(), Some("\"one\"".into()))),
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        let previous = repo.cisa_cursor().unwrap();
        repo.publish_cisa(previous.as_ref(), None, || Ok(()), || Ok(()))
            .unwrap();
        let source = directory.path().join("osv.json");
        std::fs::write(
            &source,
            r#"[
            {"id":"CVE-2099-0001","modified":"2026-01-01T00:00:00Z","summary":"Описание OSV"},
            {"id":"OSV-2","modified":"2026-01-01T00:00:00Z","aliases":["CVE-2099-0001"]}
        ]"#,
        )
        .unwrap();
        let records = ImportRecords::read(LocalImportSource::Osv, &source, || Ok(())).unwrap();
        let mut batch = repo.preview_import(records, || Ok(())).unwrap();
        assert_eq!(batch.summary.new_records, 2);
        repo.apply_import(&mut batch, || Ok(()), || Ok(())).unwrap();
        let detail = repo.detail("CVE-2099-0001").unwrap().unwrap();
        assert_eq!(detail.entry.title, "Описание OSV");
        assert_eq!(detail.records.len(), 2);
        let alias = repo.detail("OSV-2").unwrap().unwrap();
        assert!(alias
            .records
            .iter()
            .any(|source| source.kind == SourceKind::CisaKev));
        let query = CatalogQuery {
            search: String::new(),
            severity: None,
            source: Some(SourceKind::CisaKev),
            kev: Some(true),
            sort_by: CatalogSort::Id,
            direction: SortDirection::Asc,
            page: 1,
            page_size: 10,
        };
        assert_eq!(repo.query(&query).unwrap().filtered_total, 2);

        let stale = parse(feed("2026-01-01T00:00:00Z", vec![record("CVE-2099-0002")])).unwrap();
        assert_eq!(
            repo.publish_cisa(previous.as_ref(), Some((stale, None)), || Ok(()), || Ok(())),
            Err(Error::StaleCisaFeed)
        );
        let updated = parse(feed("2026-01-03T00:00:00Z", vec![record("CVE-2099-0002")])).unwrap();
        repo.publish_cisa(
            previous.as_ref(),
            Some((updated, None)),
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        let local = repo.detail("CVE-2099-0001").unwrap().unwrap();
        assert_eq!(local.entry.title, "Описание OSV");
        assert_eq!(local.records.len(), 1);
        assert_eq!(repo.query(&query).unwrap().filtered_total, 1);
        let versions: u32 = repo
            .0
            .query_row(
                "SELECT count(*) FROM cisa_kev_snapshots WHERE instr(payload, 'futureField') > 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(versions, 2);
        drop(repo);
        let repo = CatalogRepository::open(&database).unwrap();
        assert_eq!(repo.cisa_summary().unwrap().unwrap().count, 1);
        assert!(repo.detail("CVE-2099-0002").unwrap().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "uses the official live CISA HTTPS endpoint"]
    async fn downloads_official_snapshot_into_temporary_catalog() {
        let (_enabled, enabled) = watch::channel(true);
        let (_cancel, cancel) = watch::channel(false);
        let reply = FeedHttp::new()
            .unwrap()
            .get(FeedEndpoint::CisaKev, None, enabled, cancel)
            .await;
        let FeedResponse::Snapshot { etag, bytes } = reply.expect("CISA HTTPS request") else {
            panic!("expected a full catalog");
        };
        let snapshot = Snapshot::parse(bytes, || Ok(())).expect("official CISA JSON");
        let directory = tempfile::tempdir().unwrap();
        let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
        repo.publish_cisa(None, Some((snapshot, etag)), || Ok(()), || Ok(()))
            .unwrap();
        let summary = repo.cisa_summary().unwrap().unwrap();
        eprintln!(
            "Published {} KEV records from CISA catalog {}",
            summary.count, summary.version
        );
    }
}
