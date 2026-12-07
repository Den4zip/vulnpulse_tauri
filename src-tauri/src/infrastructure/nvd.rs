use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime, UtcOffset};

use crate::{
    contracts::{CommandErrorCode as Error, NvdHistoryDto, NvdSummaryDto},
    domain::{valid_cve_id, Severity},
};

use super::{
    observation::{save_observation, Observation},
    osv::timestamp,
    CatalogRepository,
};

pub(crate) const PAGE_SIZE: u32 = 2_000;
const MAX_RECORDS: u32 = 20_000;
const MAX_WINDOW_BYTES: usize = 128 * 1024 * 1024;
const WINDOW: Duration = Duration::days(7);
const HISTORY_WINDOW: Duration = Duration::days(30);
const OVERLAP: Duration = Duration::minutes(30);
const INDEX_DELAY: Duration = Duration::minutes(5);
const HISTORY_START: &str = "1988-01-01T00:00:00Z";

#[derive(Clone, Copy)]
pub(crate) struct Window {
    start: OffsetDateTime,
    end: OffsetDateTime,
}

impl Window {
    pub fn new(cursor: Option<&Cursor>, now: OffsetDateTime) -> Result<Self, Error> {
        let ready = ready_time(now)?;
        let from = match cursor {
            Some(cursor) => {
                let last = parse_time(&cursor.covered_until)?;
                if last > ready {
                    return Err(Error::InvalidNvdFeed);
                }
                last - OVERLAP
            }
            None => ready - WINDOW,
        };
        Ok(Self {
            start: from,
            end: ready.min(from + WINDOW),
        })
    }

    pub(crate) fn for_history(cursor: &HistoryCursor) -> Result<Option<Self>, Error> {
        let start = parse_time(&cursor.next_from)?;
        let target = parse_time(&cursor.target_until)?;
        if start >= target {
            return Ok(None);
        }
        let end = start
            .checked_add(HISTORY_WINDOW)
            .unwrap_or(target)
            .min(target);
        Ok(Some(Self { start, end }))
    }

    pub fn request_dates(&self) -> Result<(String, String), Error> {
        let format = |value: OffsetDateTime| value.format(&Rfc3339).map_err(|_| Error::Unavailable);
        Ok((format(self.start)?, format(self.end)?))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    run_id: i64,
    covered_until: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HistoryCursor {
    pub next_from: String,
    pub target_until: String,
    pub completed_windows: u32,
    pub total_windows: u32,
}

pub(crate) struct Batch {
    pub window: Window,
    ids: HashSet<String>,
    records: Vec<Record>,
    total: Option<u32>,
    bytes: usize,
}

impl Batch {
    pub fn new(window: Window) -> Self {
        Self {
            window,
            ids: HashSet::new(),
            records: Vec::new(),
            total: None,
            bytes: 0,
        }
    }

    pub fn count(&self) -> u32 {
        self.records.len() as u32
    }

    pub fn complete(&self) -> bool {
        self.total == Some(self.count())
    }

    pub fn add_page(
        &mut self,
        bytes: Vec<u8>,
        check: impl Fn() -> Result<(), Error>,
    ) -> Result<u32, Error> {
        check()?;
        self.bytes += bytes.len();
        if self.bytes > MAX_WINDOW_BYTES {
            return Err(Error::FeedLimit);
        }
        let page: Page<'_> = serde_json::from_slice(&bytes).map_err(invalid)?;
        if page.total_results > MAX_RECORDS {
            return Err(Error::FeedLimit);
        }
        let offset = self.count();
        let size = page.vulnerabilities.len() as u32;
        if self.total.is_some_and(|total| total != page.total_results) {
            return Err(Error::ImportChanged);
        }
        if page.format != "NVD_CVE"
            || page.version != "2.0"
            || page.start_index != offset
            || size != PAGE_SIZE.min(page.total_results.saturating_sub(offset))
            || (page.results_per_page != size && page.results_per_page != PAGE_SIZE)
            || self.complete()
        {
            return Err(Error::InvalidNvdFeed);
        }
        for item in page.vulnerabilities {
            check()?;
            let record = Record::parse(item.cve, &self.window)?;
            if !self.ids.insert(record.id.clone()) {
                return Err(Error::InvalidNvdFeed);
            }
            self.records.push(record);
        }
        self.total = Some(page.total_results);
        Ok(page.total_results)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page<'a> {
    results_per_page: u32,
    start_index: u32,
    total_results: u32,
    format: String,
    version: String,
    #[serde(borrow)]
    vulnerabilities: Vec<Item<'a>>,
}

#[derive(Deserialize)]
struct Item<'a> {
    #[serde(borrow)]
    cve: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: String,
    last_modified: String,
    vuln_status: String,
    descriptions: Vec<Description>,
    #[serde(default)]
    metrics: Metrics,
}

#[derive(Deserialize)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default)]
    cvss_metric_v40: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v31: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v30: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    source: String,
    cvss_data: MetricData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetricData {
    version: String,
    base_score: f64,
    vector_string: Option<String>,
}

struct Record {
    id: String,
    title: String,
    description: String,
    published_at: String,
    modified_at: String,
    rejected: bool,
    score: Option<u32>,
    severity: Severity,
    cvss_version: Option<String>,
    cvss_vector: Option<String>,
    raw: String,
}

impl Record {
    fn parse(raw: &RawValue, window: &Window) -> Result<Self, Error> {
        let cve: Cve = serde_json::from_str(raw.get()).map_err(invalid)?;
        let modified = parse_time(&cve.last_modified)?;
        if !valid_cve_id(&cve.id)
            || modified < window.start
            || modified > window.end
            || cve.descriptions.iter().any(|description| {
                description.value.len() > 98_304 || description.value.contains('\0')
            })
        {
            return Err(Error::InvalidNvdFeed);
        }
        let rejected = matches!(cve.vuln_status.as_str(), "Rejected" | "REJECT");
        let metric = if rejected {
            None
        } else {
            cve.metrics.nvd_score()
        };
        let score = metric.as_ref().map(|metric| (metric.score, metric.legacy));
        let description = cve
            .descriptions
            .iter()
            .find(|desc| desc.lang == "en" && !desc.value.trim().is_empty())
            .or_else(|| cve.descriptions.first())
            .map(|desc| desc.value.trim())
            .unwrap_or("");
        let title = if description.is_empty() {
            cve.id.clone()
        } else {
            let mut title: String = description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(160)
                .collect();
            if description.chars().count() > 160 {
                title.push('…');
            }
            title
        };
        let mut payload: Value = serde_json::from_str(raw.get()).map_err(invalid)?;
        payload.sort_all_objects();
        Ok(Self {
            id: cve.id,
            title,
            description: description.to_owned(),
            published_at: timestamp(parse_time(&cve.published)?).map_err(invalid)?,
            modified_at: timestamp(modified).map_err(invalid)?,
            rejected,
            score: score.map(|(score, _)| score),
            severity: score.map_or(Severity::Unknown, |(score, legacy)| severity(score, legacy)),
            cvss_version: metric.as_ref().map(|metric| metric.version.clone()),
            cvss_vector: metric.as_ref().and_then(|metric| metric.vector.clone()),
            raw: payload.to_string(),
        })
    }
}

impl Metrics {
    fn nvd_score(&self) -> Option<NvdScore> {
        [
            ("4.0", &self.cvss_metric_v40),
            ("3.1", &self.cvss_metric_v31),
            ("3.0", &self.cvss_metric_v30),
            ("2.0", &self.cvss_metric_v2),
        ]
        .into_iter()
        .find_map(|(version, metrics)| {
            metrics.iter().find_map(|metric| {
                let score = metric.cvss_data.base_score;
                (metric.source.eq_ignore_ascii_case("nvd@nist.gov")
                    && metric.cvss_data.version == version
                    && (0.0..=10.0).contains(&score))
                .then(|| NvdScore {
                    score: (score * 10.0).round() as u32,
                    legacy: version == "2.0",
                    version: metric.cvss_data.version.clone(),
                    vector: metric.cvss_data.vector_string.clone(),
                })
            })
        })
    }
}

struct NvdScore {
    score: u32,
    legacy: bool,
    version: String,
    vector: Option<String>,
}

fn severity(score: u32, legacy: bool) -> Severity {
    match score {
        0 if !legacy => Severity::None,
        0..=39 => Severity::Low,
        40..=69 => Severity::Medium,
        90..=100 if !legacy => Severity::Critical,
        _ => Severity::High,
    }
}

fn parse_time(value: &str) -> Result<OffsetDateTime, Error> {
    if value.len() > 35 {
        return Err(Error::InvalidNvdFeed);
    }
    OffsetDateTime::parse(value, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{value}Z"), &Rfc3339))
        .map(|value| value.to_offset(UtcOffset::UTC))
        .map_err(invalid)
}

fn invalid<T>(_: T) -> Error {
    Error::InvalidNvdFeed
}

fn ready_time(now: OffsetDateTime) -> Result<OffsetDateTime, Error> {
    let ready = now.to_offset(UtcOffset::UTC) - INDEX_DELAY;
    ready
        .replace_nanosecond(ready.nanosecond() / 1_000_000 * 1_000_000)
        .map_err(|_| Error::Unavailable)
}

fn history_window_count(start: OffsetDateTime, end: OffsetDateTime) -> Result<u32, Error> {
    if end <= start {
        return Ok(0);
    }
    let seconds = (end - start).whole_seconds();
    let window = HISTORY_WINDOW.whole_seconds();
    let count = (seconds + window - 1) / window;
    u32::try_from(count).map_err(|_| Error::FeedLimit)
}

fn cursor(connection: &Connection) -> Result<Option<Cursor>, Error> {
    Ok(connection
        .query_row(
            "SELECT id, covered_until FROM nvd_runs
             WHERE mode = 'incremental' ORDER BY id DESC LIMIT 1",
            [],
            |row| {
                Ok(Cursor {
                    run_id: row.get(0)?,
                    covered_until: row.get(1)?,
                })
            },
        )
        .optional()?)
}

struct HistoryRow {
    started_from: String,
    next_from: String,
    target_until: String,
    completed_windows: u32,
    total_windows: u32,
    received: u32,
    applied: u32,
    updated_at: String,
    completed_at: Option<String>,
}

fn history_row(connection: &Connection) -> Result<Option<HistoryRow>, Error> {
    Ok(connection
        .query_row(
            "SELECT started_from,next_from,target_until,completed_windows,total_windows,
                    received,applied,updated_at,completed_at
             FROM nvd_history WHERE id = 1",
            [],
            |row| {
                Ok(HistoryRow {
                    started_from: row.get(0)?,
                    next_from: row.get(1)?,
                    target_until: row.get(2)?,
                    completed_windows: row.get(3)?,
                    total_windows: row.get(4)?,
                    received: row.get(5)?,
                    applied: row.get(6)?,
                    updated_at: row.get(7)?,
                    completed_at: row.get(8)?,
                })
            },
        )
        .optional()?)
}

impl CatalogRepository {
    pub fn nvd_cursor(&self) -> Result<Option<Cursor>, Error> {
        cursor(&self.0)
    }

    pub fn nvd_summary(&self) -> Result<Option<NvdSummaryDto>, Error> {
        Ok(self
            .0
            .query_row(
                "SELECT covered_from, covered_until, checked_at, received, applied
             FROM nvd_runs WHERE mode = 'incremental' ORDER BY id DESC LIMIT 1",
                [],
                |row| {
                    Ok(NvdSummaryDto {
                        covered_from: row.get(0)?,
                        covered_until: row.get(1)?,
                        checked_at: row.get(2)?,
                        received: row.get(3)?,
                        applied: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn nvd_history_summary(&self) -> Result<Option<NvdHistoryDto>, Error> {
        Ok(history_row(&self.0)?.map(|row| NvdHistoryDto {
            started_from: row.started_from,
            next_from: row.next_from,
            target_until: row.target_until,
            completed_windows: row.completed_windows,
            total_windows: row.total_windows,
            received: row.received,
            applied: row.applied,
            updated_at: row.updated_at,
            completed_at: row.completed_at,
        }))
    }

    pub fn ensure_nvd_history(&mut self, now: OffsetDateTime) -> Result<HistoryCursor, Error> {
        let target = ready_time(now)?;
        let updated_at = timestamp(now.to_offset(UtcOffset::UTC)).map_err(invalid)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cursor = match history_row(&tx)? {
            Some(row) if row.completed_at.is_some() => HistoryCursor {
                next_from: row.next_from,
                target_until: row.target_until,
                completed_windows: row.completed_windows,
                total_windows: row.total_windows,
            },
            Some(row) => {
                let start = parse_time(&row.started_from)?;
                let next = parse_time(&row.next_from)?;
                let old_target = parse_time(&row.target_until)?;
                let target = target.max(old_target).max(next);
                let total_windows = history_window_count(start, target)?;
                let target_until = timestamp(target).map_err(invalid)?;
                tx.execute(
                    "UPDATE nvd_history
                     SET target_until=?1,total_windows=?2,updated_at=?3 WHERE id=1",
                    params![target_until, total_windows, updated_at],
                )?;
                HistoryCursor {
                    next_from: row.next_from,
                    target_until,
                    completed_windows: row.completed_windows,
                    total_windows,
                }
            }
            None => {
                let start = parse_time(HISTORY_START)?;
                if target <= start {
                    return Err(Error::InvalidNvdFeed);
                }
                let total_windows = history_window_count(start, target)?;
                let started_from = timestamp(start).map_err(invalid)?;
                let target_until = timestamp(target).map_err(invalid)?;
                tx.execute(
                    "INSERT INTO nvd_history
                     (id,started_from,next_from,target_until,completed_windows,total_windows,
                      received,applied,updated_at,completed_at)
                     VALUES (1,?1,?1,?2,0,?3,0,0,?4,NULL)",
                    params![started_from, target_until, total_windows, updated_at],
                )?;
                HistoryCursor {
                    next_from: started_from,
                    target_until,
                    completed_windows: 0,
                    total_windows,
                }
            }
        };
        tx.commit()?;
        Ok(cursor)
    }

    pub fn publish_nvd_history(
        &mut self,
        previous: &HistoryCursor,
        batch: Batch,
        advance: impl Fn() -> Result<(), Error>,
        commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<HistoryCursor, Error> {
        if !batch.complete() {
            return Err(Error::InvalidNvdFeed);
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = history_row(&tx)?.ok_or(Error::ImportChanged)?;
        if row.completed_at.is_some()
            || row.next_from != previous.next_from
            || row.target_until != previous.target_until
            || row.completed_windows != previous.completed_windows
            || row.total_windows != previous.total_windows
        {
            return Err(Error::ImportChanged);
        }
        let from = timestamp(batch.window.start).map_err(invalid)?;
        let through = timestamp(batch.window.end).map_err(invalid)?;
        if from != previous.next_from || through > previous.target_until {
            return Err(Error::ImportChanged);
        }
        let checked_at = timestamp(OffsetDateTime::now_utc()).map_err(|_| Error::Unavailable)?;
        tx.execute(
            "INSERT INTO nvd_runs (covered_from,covered_until,checked_at,received,applied,mode)
             VALUES (?1,?2,?3,?4,0,'history')",
            params![from, through.clone(), checked_at.clone(), batch.count()],
        )?;
        let run_id = tx.last_insert_rowid();
        let mut applied = 0;
        for record in &batch.records {
            advance()?;
            applied += u32::from(write_record(&tx, run_id, &checked_at, record)?);
        }
        tx.execute(
            "UPDATE nvd_runs SET applied=?1 WHERE id=?2",
            params![applied, run_id],
        )?;
        let completed_windows = row
            .completed_windows
            .checked_add(1)
            .ok_or(Error::Unavailable)?;
        let received = row
            .received
            .checked_add(batch.count())
            .ok_or(Error::Unavailable)?;
        let applied_total = row.applied.checked_add(applied).ok_or(Error::Unavailable)?;
        let completed_at = if through >= row.target_until {
            Some(checked_at.clone())
        } else {
            None
        };
        tx.execute(
            "UPDATE nvd_history
             SET next_from=?1,completed_windows=?2,received=?3,applied=?4,updated_at=?5,
                 completed_at=?6
             WHERE id=1",
            params![
                through.clone(),
                completed_windows,
                received,
                applied_total,
                checked_at,
                completed_at
            ],
        )?;
        commit()?;
        tx.commit()?;
        Ok(HistoryCursor {
            next_from: through,
            target_until: row.target_until,
            completed_windows,
            total_windows: row.total_windows,
        })
    }

    pub fn publish_nvd(
        &mut self,
        previous: Option<&Cursor>,
        batch: Batch,
        advance: impl Fn() -> Result<(), Error>,
        commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !batch.complete() {
            return Err(Error::InvalidNvdFeed);
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if cursor(&tx)?.as_ref() != previous {
            return Err(Error::ImportChanged);
        }
        let checked_at = timestamp(OffsetDateTime::now_utc()).map_err(|_| Error::Unavailable)?;
        let from = timestamp(batch.window.start).map_err(invalid)?;
        let through = timestamp(batch.window.end).map_err(invalid)?;
        tx.execute(
            "INSERT INTO nvd_runs (covered_from,covered_until,checked_at,received,applied) VALUES (?1,?2,?3,?4,0)",
            params![from, through, checked_at, batch.count()],
        )?;
        let run_id = tx.last_insert_rowid();
        let mut applied = 0;
        for record in &batch.records {
            advance()?;
            applied += u32::from(write_record(&tx, run_id, &checked_at, record)?);
        }
        tx.execute(
            "UPDATE nvd_runs SET applied=?1 WHERE id=?2",
            params![applied, run_id],
        )?;
        commit()?;
        tx.commit()?;
        Ok(())
    }
}

fn write_record(tx: &Connection, run: i64, now: &str, record: &Record) -> Result<bool, Error> {
    let latest = tx.prepare_cached(
        "SELECT modified_at, payload = ?2 FROM nvd_revisions WHERE cve_id=?1 ORDER BY modified_at DESC LIMIT 1",
    )?.query_row(params![record.id, record.raw], |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))).optional()?;
    if let Some((latest, equal)) = latest {
        if record.modified_at < latest || (record.modified_at == latest && equal) {
            return Ok(false);
        }
        if record.modified_at == latest {
            return Err(Error::ImportChanged);
        }
    }
    save_observation(
        tx,
        Observation {
            kind: crate::domain::SourceKind::Nvd,
            reference: &record.id,
            aliases: &[],
            title: &record.title,
            description: &record.description,
            published_at: Some(&record.published_at),
            modified_at: Some(&record.modified_at),
            withdrawn_at: record.rejected.then_some(record.modified_at.as_str()),
            retrieved_at: now,
            severity: record.severity,
            cvss: record.score,
            cvss_version: record.cvss_version.as_deref(),
            cvss_vector: record.cvss_vector.as_deref(),
        },
    )?;
    tx.prepare_cached(
        "INSERT INTO nvd_revisions (cve_id,modified_at,run_id,payload) VALUES (?1,?2,?3,?4)",
    )?
    .execute(params![record.id, record.modified_at, run, record.raw])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{LocalImportSource, SourceKind},
        infrastructure::{
            feed_http::{FeedEndpoint, FeedHttp, FeedResponse},
            local_import::ImportRecords,
        },
    };
    use serde_json::json;

    fn window() -> Window {
        Window::new(None, parse_time("2026-01-03T00:00:00Z").unwrap()).unwrap()
    }

    fn page(offset: u32, total: u32, items: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "resultsPerPage": items.len(), "startIndex": offset, "totalResults": total,
            "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items,
        }))
        .unwrap()
    }

    fn item(id: &str) -> Value {
        item_at(id, "2026-01-01T00:00:00.123", "2025-01-01T00:00:00.123")
    }

    fn item_at(id: &str, modified: &str, published: &str) -> Value {
        json!({"cve": {
            "id": id, "published":published, "lastModified":modified,
            "vulnStatus":"Analyzed", "descriptions":[{"lang":"en","value":"Synthetic record"}],
            "metrics": {"cvssMetricV31": [
                {"source":"vendor.example","cvssData":{"version":"3.1","baseScore":9.8}},
                {"source":"nvd@nist.gov","cvssData":{"version":"3.1","baseScore":8.1}}
            ]}, "configurations": [{"example":true}]
        }})
    }

    #[test]
    fn validates_page_offsets_totals_and_duplicate_ids() {
        let mut batch = Batch::new(window());
        let records = (0..PAGE_SIZE)
            .map(|i| item(&format!("CVE-2099-{i:04}")))
            .collect();
        batch
            .add_page(page(0, PAGE_SIZE + 1, records), || Ok(()))
            .unwrap();
        assert!(!batch.complete());
        assert_eq!(
            batch
                .add_page(page(PAGE_SIZE, PAGE_SIZE + 2, vec![]), || Ok(()))
                .err(),
            Some(Error::ImportChanged)
        );
        for bytes in [
            page(0, PAGE_SIZE + 1, vec![]),
            page(PAGE_SIZE, PAGE_SIZE + 1, vec![]),
            page(PAGE_SIZE, PAGE_SIZE + 1, vec![item("CVE-2099-0001")]),
        ] {
            assert_eq!(
                batch.add_page(bytes, || Ok(())).err(),
                Some(Error::InvalidNvdFeed)
            );
        }
        batch
            .add_page(
                page(PAGE_SIZE, PAGE_SIZE + 1, vec![item("CVE-2099-3000")]),
                || Ok(()),
            )
            .unwrap();
        assert!(batch.complete());
    }

    #[test]
    fn publishes_cursor_with_revisions_and_retains_local_provenance() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.sqlite3");
        let mut repo = CatalogRepository::open(&path).unwrap();
        let id = "CVE-2099-0001";
        let fixture = || {
            let mut batch = Batch::new(window());
            batch
                .add_page(page(0, 1, vec![item(id)]), || Ok(()))
                .unwrap();
            batch
        };
        assert_eq!(
            repo.publish_nvd(None, fixture(), || Ok(()), || Err(Error::ImportCancelled)),
            Err(Error::ImportCancelled)
        );
        assert!(repo.nvd_cursor().unwrap().is_none());
        assert!(repo.detail(id).unwrap().is_none());
        repo.publish_nvd(None, fixture(), || Ok(()), || Ok(()))
            .unwrap();
        let cursor = repo.nvd_cursor().unwrap().unwrap();
        let initial = repo.detail(id).unwrap().unwrap();
        assert_eq!(initial.entry.cvss, Some(81));
        assert!(matches!(initial.entry.severity, Severity::High));
        let next = Window::new(Some(&cursor), parse_time("2026-02-01T00:00:00Z").unwrap()).unwrap();
        assert!(next.start < parse_time(&cursor.covered_until).unwrap());
        assert_eq!(next.end - next.start, WINDOW);
        assert_eq!(
            repo.publish_nvd(None, fixture(), || Ok(()), || Ok(())),
            Err(Error::ImportChanged)
        );
        repo.publish_nvd(Some(&cursor), fixture(), || Ok(()), || Ok(()))
            .unwrap();
        assert_eq!(repo.nvd_summary().unwrap().unwrap().applied, 0);

        let file = directory.path().join("osv.json");
        std::fs::write(
            &file,
            json!({"id":id,"modified":"2026-01-01T00:00:00Z","summary":"Local title"}).to_string(),
        )
        .unwrap();
        let records = ImportRecords::read(LocalImportSource::Osv, &file, || Ok(())).unwrap();
        let mut local = repo.preview_import(records, || Ok(())).unwrap();
        assert_eq!(local.summary.new_records, 1);
        repo.apply_import(&mut local, || Ok(()), || Ok(())).unwrap();
        let cursor = repo.nvd_cursor().unwrap().unwrap();
        let mut rejected = item(id);
        rejected["cve"]["vulnStatus"] = "Rejected".into();
        rejected["cve"]["lastModified"] = "2026-01-02T00:00:00.123".into();
        let mut batch = Batch::new(window());
        batch
            .add_page(page(0, 1, vec![rejected]), || Ok(()))
            .unwrap();
        repo.publish_nvd(Some(&cursor), batch, || Ok(()), || Ok(()))
            .unwrap();
        drop(repo);
        let repo = CatalogRepository::open(&path).unwrap();
        let detail = repo.detail(id).unwrap().unwrap();
        assert_eq!(detail.entry.title, "Local title");
        assert_eq!(detail.entry.cvss, None);
        assert_eq!(detail.withdrawn_at, None);
        assert!(detail
            .records
            .iter()
            .any(|source| source.kind == SourceKind::Nvd));
        let revisions: u32 = repo
            .0
            .query_row(
                "SELECT count(*) FROM nvd_revisions WHERE instr(payload,'configurations') > 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(revisions, 2);
    }

    #[test]
    fn history_resumes_in_windows_without_moving_the_incremental_cursor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.sqlite3");
        let now = parse_time("1988-02-01T00:00:00Z").unwrap();
        let mut repo = CatalogRepository::open(&path).unwrap();
        let cursor = repo.ensure_nvd_history(now).unwrap();
        assert_eq!(cursor.completed_windows, 0);
        assert_eq!(cursor.total_windows, 2);
        assert!(repo.nvd_cursor().unwrap().is_none());
        assert!(repo.nvd_summary().unwrap().is_none());

        let window = Window::for_history(&cursor).unwrap().unwrap();
        let mut batch = Batch::new(window);
        batch
            .add_page(
                page(
                    0,
                    1,
                    vec![item_at(
                        "CVE-1988-0001",
                        "1988-01-15T00:00:00.123",
                        "1988-01-01T00:00:00.123",
                    )],
                ),
                || Ok(()),
            )
            .unwrap();
        let next = repo
            .publish_nvd_history(&cursor, batch, || Ok(()), || Ok(()))
            .unwrap();
        assert_eq!(next.completed_windows, 1);
        assert_eq!(
            parse_time(&next.next_from).unwrap(),
            parse_time("1988-01-31T00:00:00Z").unwrap()
        );
        assert!(repo.nvd_cursor().unwrap().is_none());
        assert!(repo.nvd_summary().unwrap().is_none());
        let summary = repo.nvd_history_summary().unwrap().unwrap();
        assert_eq!(summary.completed_windows, 1);
        assert_eq!(summary.received, 1);
        assert_eq!(summary.applied, 1);
        assert!(summary.completed_at.is_none());
        assert_eq!(
            repo.detail("CVE-1988-0001").unwrap().unwrap().entry.cvss,
            Some(81)
        );
        let mut stale = Batch::new(Window::for_history(&cursor).unwrap().unwrap());
        stale
            .add_page(
                page(
                    0,
                    1,
                    vec![item_at(
                        "CVE-1988-0001",
                        "1988-01-15T00:00:00.123",
                        "1988-01-01T00:00:00.123",
                    )],
                ),
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            repo.publish_nvd_history(&cursor, stale, || Ok(()), || Ok(())),
            Err(Error::ImportChanged)
        );

        drop(repo);
        let mut repo = CatalogRepository::open(&path).unwrap();
        let resumed = repo.ensure_nvd_history(now).unwrap();
        assert_eq!(resumed.next_from, next.next_from);
        let window = Window::for_history(&resumed).unwrap().unwrap();
        let mut batch = Batch::new(window);
        batch
            .add_page(
                page(
                    0,
                    1,
                    vec![item_at(
                        "CVE-1988-0002",
                        "1988-01-31T12:00:00.123",
                        "1988-01-01T00:00:00.123",
                    )],
                ),
                || Ok(()),
            )
            .unwrap();
        let completed = repo
            .publish_nvd_history(&resumed, batch, || Ok(()), || Ok(()))
            .unwrap();
        assert_eq!(completed.completed_windows, 2);
        let summary = repo.nvd_history_summary().unwrap().unwrap();
        assert_eq!(summary.completed_windows, 2);
        assert!(summary.completed_at.is_some());
        assert!(Window::for_history(&completed).unwrap().is_none());
        assert!(repo.nvd_cursor().unwrap().is_none());
    }

    #[test]
    fn cancelled_history_window_rolls_back_and_can_be_retried() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.sqlite3");
        let now = parse_time("1988-02-01T00:00:00Z").unwrap();
        let mut repo = CatalogRepository::open(&path).unwrap();
        let cursor = repo.ensure_nvd_history(now).unwrap();
        let id = "CVE-1988-0003";
        let fixture = || {
            let mut batch = Batch::new(Window::for_history(&cursor).unwrap().unwrap());
            batch
                .add_page(
                    page(
                        0,
                        1,
                        vec![item_at(
                            id,
                            "1988-01-20T00:00:00.123",
                            "1988-01-01T00:00:00.123",
                        )],
                    ),
                    || Ok(()),
                )
                .unwrap();
            batch
        };
        assert_eq!(
            repo.publish_nvd_history(
                &cursor,
                fixture(),
                || Ok(()),
                || Err(Error::ImportCancelled)
            ),
            Err(Error::ImportCancelled)
        );
        let summary = repo.nvd_history_summary().unwrap().unwrap();
        assert_eq!(summary.completed_windows, 0);
        assert_eq!(summary.received, 0);
        assert!(repo.detail(id).unwrap().is_none());

        repo.publish_nvd_history(&cursor, fixture(), || Ok(()), || Ok(()))
            .unwrap();
        let summary = repo.nvd_history_summary().unwrap().unwrap();
        assert_eq!(summary.completed_windows, 1);
        assert_eq!(summary.received, 1);
        assert!(repo.detail(id).unwrap().is_some());
    }

    #[test]
    fn history_does_not_replace_the_incremental_cursor() {
        let directory = tempfile::tempdir().unwrap();
        let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
        let mut incremental = Batch::new(window());
        incremental
            .add_page(page(0, 1, vec![item("CVE-2099-0004")]), || Ok(()))
            .unwrap();
        repo.publish_nvd(None, incremental, || Ok(()), || Ok(()))
            .unwrap();
        let cursor = repo.nvd_cursor().unwrap().unwrap();

        let history = repo
            .ensure_nvd_history(parse_time("1988-02-01T00:00:00Z").unwrap())
            .unwrap();
        let mut batch = Batch::new(Window::for_history(&history).unwrap().unwrap());
        batch
            .add_page(
                page(
                    0,
                    1,
                    vec![item_at(
                        "CVE-1988-0004",
                        "1988-01-15T00:00:00.123",
                        "1988-01-01T00:00:00.123",
                    )],
                ),
                || Ok(()),
            )
            .unwrap();
        repo.publish_nvd_history(&history, batch, || Ok(()), || Ok(()))
            .unwrap();

        let after = repo.nvd_cursor().unwrap().unwrap();
        assert_eq!(after.run_id, cursor.run_id);
        assert_eq!(after.covered_until, cursor.covered_until);
        assert_eq!(
            repo.nvd_summary().unwrap().unwrap().covered_until,
            cursor.covered_until
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "uses the official live NVD HTTPS endpoint"]
    async fn downloads_recent_nvd_window_into_temporary_catalog() {
        let (network, enabled) = tokio::sync::watch::channel(true);
        let (_cancel, signal) = tokio::sync::watch::channel(false);
        let http = FeedHttp::new().unwrap();
        let mut batch = Batch::new(Window::new(None, OffsetDateTime::now_utc()).unwrap());
        while !batch.complete() {
            let response = http
                .get(
                    FeedEndpoint::Nvd {
                        window: &batch.window,
                        offset: batch.count(),
                        key: None,
                    },
                    None,
                    enabled.clone(),
                    signal.clone(),
                )
                .await
                .expect("NVD HTTPS request");
            let FeedResponse::Snapshot { bytes, .. } = response else {
                panic!("expected a JSON page");
            };
            let offset = batch.count();
            match batch.add_page(bytes.clone(), || Ok(())) {
                Ok(total) => eprintln!(
                    "NVD page at {offset}: {} of {total} records validated",
                    batch.count()
                ),
                Err(error) => {
                    let page: Page<'_> =
                        serde_json::from_slice(&bytes).expect("NVD response envelope");
                    eprintln!("NVD page at {offset}: returned offset={}, page size={}, total={}, records={}",
                        page.start_index, page.results_per_page, page.total_results, page.vulnerabilities.len());
                    for item in page.vulnerabilities {
                        if Record::parse(item.cve, &batch.window).is_err() {
                            let header: Value = serde_json::from_str(item.cve.get()).unwrap();
                            eprintln!(
                                "Invalid CVE metadata: id={}, lastModified={}, status={}",
                                header["id"], header["lastModified"], header["vulnStatus"]
                            );
                            break;
                        }
                    }
                    panic!("NVD page contract: {error:?}");
                }
            }
        }
        drop(network);
        let directory = tempfile::tempdir().unwrap();
        let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
        repo.publish_nvd(None, batch, || Ok(()), || Ok(())).unwrap();
        let summary = repo.nvd_summary().unwrap().unwrap();
        eprintln!(
            "NVD received {} and applied {} through {}",
            summary.received, summary.applied, summary.covered_until
        );
    }
}
