use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Seek, Write},
    path::Path,
};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use time::OffsetDateTime;

use super::{
    fstec,
    observation::{resolve_entry, save_observation, Observation},
    osv, CatalogRepository,
};
use crate::{
    contracts::{CommandErrorCode as Error, ImportSummary},
    domain::{cvss, ImportChange, ImportRecord, LocalImportSource},
};

const STAGE_LIMIT: u64 = 3 * 1024 * 1024 * 1024;

pub(crate) enum ImportRecords {
    Osv(Vec<ImportRecord>),
    Fstec { file: File, count: u32 },
}

pub(crate) struct ImportBatch {
    records: ImportRecords,
    changes: Vec<ImportChange>,
    pub summary: ImportSummary,
}

impl ImportRecords {
    pub fn read(
        source: LocalImportSource,
        path: &Path,
        check_cancelled: impl Fn() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        match source {
            LocalImportSource::Osv => osv::read_file(path, check_cancelled).map(Self::Osv),
            LocalImportSource::Fstec => {
                let mut writer = BufWriter::new(tempfile::tempfile().map_err(unavailable)?);
                let mut count = 0;
                let mut size = 0;
                fstec::read_file(path, check_cancelled, |record| {
                    let json = serde_json::to_vec(&record).map_err(unavailable)?;
                    size += json.len() as u64 + 1;
                    if size > STAGE_LIMIT {
                        return Err(Error::FstecLimit);
                    }
                    writer.write_all(&json).map_err(unavailable)?;
                    writer.write_all(b"\n").map_err(unavailable)?;
                    count += 1;
                    Ok(())
                })?;
                let file = writer.into_inner().map_err(unavailable)?;
                Ok(Self::Fstec { file, count })
            }
        }
    }

    pub fn len(&self) -> u32 {
        match self {
            Self::Osv(records) => records.len() as u32,
            Self::Fstec { count, .. } => *count,
        }
    }

    fn source(&self) -> LocalImportSource {
        match self {
            Self::Osv(_) => LocalImportSource::Osv,
            Self::Fstec { .. } => LocalImportSource::Fstec,
        }
    }

    fn for_each(
        &mut self,
        mut visit: impl FnMut(&ImportRecord) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match self {
            Self::Osv(records) => records.iter().try_for_each(visit),
            Self::Fstec { file, count } => {
                file.rewind().map_err(unavailable)?;
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                for _ in 0..*count {
                    reader.read_line(&mut line).map_err(unavailable)?;
                    let record = serde_json::from_str(&line).map_err(unavailable)?;
                    visit(&record)?;
                    line.clear();
                }
                if reader.read_line(&mut line).map_err(unavailable)? != 0 {
                    return Err(Error::Unavailable);
                }
                Ok(())
            }
        }
    }
}

fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

impl CatalogRepository {
    pub fn last_import_at(&self, source: LocalImportSource) -> rusqlite::Result<Option<String>> {
        let table = import_table(source);
        self.0
            .query_row(
                &format!(
                    "SELECT imported_at FROM {table} WHERE conflicts = 0 ORDER BY id DESC LIMIT 1"
                ),
                [],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn preview_import(
        &self,
        mut records: ImportRecords,
        mut advance: impl FnMut() -> Result<(), Error>,
    ) -> Result<ImportBatch, Error> {
        let tx = self.0.unchecked_transaction()?;
        let source = records.source();
        let mut changes = Vec::with_capacity(records.len() as usize);
        let mut summary = ImportSummary::default();
        records.for_each(|record| {
            let change = classify(&tx, source, record)?;
            changes.push(change);
            summary.warnings += record.warnings;
            match change {
                ImportChange::New => summary.new_records += 1,
                ImportChange::Update => summary.updates += 1,
                ImportChange::Unchanged => summary.unchanged += 1,
                ImportChange::Conflict => {
                    summary.conflicts += 1;
                    if summary.conflict_ids.len() < 20 {
                        summary.conflict_ids.push(record.id.clone());
                    }
                }
            }
            advance()
        })?;
        Ok(ImportBatch {
            records,
            changes,
            summary,
        })
    }

    pub fn apply_import(
        &mut self,
        batch: &mut ImportBatch,
        mut advance: impl FnMut() -> Result<(), Error>,
        begin_commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<String, Error> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let source = batch.records.source();
        let table = import_table(source);
        let imported_at = osv::timestamp(OffsetDateTime::now_utc()).map_err(unavailable)?;
        tx.execute(
            &format!("INSERT INTO {table} (imported_at, processed, applied, conflicts) VALUES (?1, ?2, ?3, ?4)"),
            params![imported_at, batch.records.len(), batch.summary.new_records + batch.summary.updates, batch.summary.conflicts],
        )?;
        let import_id = tx.last_insert_rowid();
        let mut changes = batch.changes.iter();
        batch.records.for_each(|record| {
            let expected = changes.next().ok_or(Error::Unavailable)?;
            if classify(&tx, source, record)? != *expected {
                return Err(Error::ImportChanged);
            }
            if matches!(expected, ImportChange::New | ImportChange::Update) {
                save_revision(&tx, source, record, &imported_at, import_id)?;
            }
            advance()
        })?;
        begin_commit()?;
        tx.commit()?;
        Ok(imported_at)
    }
}

fn import_table(source: LocalImportSource) -> &'static str {
    match source {
        LocalImportSource::Osv => "osv_imports",
        LocalImportSource::Fstec => "fstec_imports",
    }
}

fn classify(
    connection: &Connection,
    source: LocalImportSource,
    record: &ImportRecord,
) -> rusqlite::Result<ImportChange> {
    let sql = match source {
        LocalImportSource::Osv => {
            "SELECT modified_at, payload = ?2 FROM osv_revisions
                                   WHERE source_id = ?1 ORDER BY modified_at DESC LIMIT 1"
        }
        LocalImportSource::Fstec => {
            "SELECT revision_date, payload = ?2 FROM fstec_revisions
                                     WHERE source_id = ?1 ORDER BY import_id DESC LIMIT 1"
        }
    };
    let latest = connection
        .prepare_cached(sql)?
        .query_row(params![record.id, record.payload], |row| {
            Ok((row.get::<_, Option<String>>(0)?, row.get::<_, bool>(1)?))
        })
        .optional()?;
    let date = record.revision_date();
    Ok(match latest {
        Some((previous, _)) if date > previous.as_deref() => ImportChange::Update,
        Some((previous, true)) if date == previous.as_deref() => ImportChange::Unchanged,
        Some(_) => ImportChange::Conflict,
        None => {
            let occupied = match resolve_entry(connection, &record.id, &record.aliases)? {
                Some(entry_id) => connection
                    .prepare_cached(
                        "SELECT EXISTS(
                            SELECT 1 FROM catalog_source_records
                            WHERE entry_id = ?1 AND reference = ?2
                              AND kind <> ?3 AND kind IN ('osv', 'fstec')
                        )",
                    )?
                    .query_row(params![entry_id, record.id, source.key()], |row| row.get(0))?,
                None => false,
            };
            if occupied {
                ImportChange::Conflict
            } else {
                ImportChange::New
            }
        }
    })
}

fn save_revision(
    tx: &Connection,
    source: LocalImportSource,
    record: &ImportRecord,
    imported_at: &str,
    import_id: i64,
) -> rusqlite::Result<()> {
    let severity = record
        .cvss
        .as_ref()
        .map_or(crate::domain::Severity::Unknown, cvss::severity);
    save_observation(
        tx,
        Observation {
            kind: match source {
                LocalImportSource::Osv => crate::domain::SourceKind::Osv,
                LocalImportSource::Fstec => crate::domain::SourceKind::Fstec,
            },
            reference: &record.id,
            aliases: &record.aliases,
            title: &record.title,
            description: &record.description,
            published_at: record.published_at.as_deref(),
            modified_at: record.modified_at.as_deref(),
            withdrawn_at: record.withdrawn_at.as_deref(),
            retrieved_at: imported_at,
            severity,
            cvss: record.cvss.as_ref().and_then(|cvss| cvss.score),
            cvss_version: record.cvss.as_ref().map(|cvss| cvss.version.as_str()),
            cvss_vector: record.cvss.as_ref().map(|cvss| cvss.vector.as_str()),
        },
    )?;
    let sql = match source {
        LocalImportSource::Osv => "INSERT INTO osv_revisions (source_id, modified_at, import_id, payload) VALUES (?1, ?2, ?3, ?4)",
        LocalImportSource::Fstec => "INSERT INTO fstec_revisions (source_id, revision_date, import_id, payload) VALUES (?1, ?2, ?3, ?4)",
    };
    tx.prepare_cached(sql)?.execute(params![
        record.id,
        record.revision_date(),
        import_id,
        record.payload
    ])?;
    Ok(())
}
