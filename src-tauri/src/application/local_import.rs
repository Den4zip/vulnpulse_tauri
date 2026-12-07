use std::sync::Mutex;

use crate::{
    contracts::{CommandErrorCode, ImportPhase, ImportStatus},
    domain::LocalImportSource,
    infrastructure::local_import::ImportBatch,
};

type Error = CommandErrorCode;
#[derive(Default)]
pub(crate) struct LocalImports(Mutex<Option<Job>>);

struct Job {
    status: ImportStatus,
    batch: Option<ImportBatch>,
}

impl LocalImports {
    pub fn start(&self, source: LocalImportSource) -> Result<ImportStatus, Error> {
        let mut current = self.0.lock().map_err(|_| Error::Unavailable)?;
        let id = match current.as_ref() {
            Some(job)
                if matches!(
                    job.status.phase,
                    ImportPhase::Completed | ImportPhase::Cancelled | ImportPhase::Failed
                ) =>
            {
                job.status.job_id.checked_add(1).ok_or(Error::Unavailable)?
            }
            Some(_) => return Err(Error::Busy),
            None => 1,
        };
        let status = ImportStatus {
            job_id: id,
            source,
            phase: ImportPhase::Choosing,
            processed: 0,
            total: None,
            summary: None,
            imported_at: None,
            error: None,
        };
        *current = Some(Job {
            status: status.clone(),
            batch: None,
        });
        Ok(status)
    }

    pub fn current(&self) -> Result<Option<ImportStatus>, Error> {
        let current = self.0.lock().map_err(|_| Error::Unavailable)?;
        Ok(current.as_ref().map(|job| job.status.clone()))
    }

    fn change<T>(
        &self,
        id: u32,
        edit: impl FnOnce(&mut Job) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut current = self.0.lock().map_err(|_| Error::Unavailable)?;
        let job = current
            .as_mut()
            .filter(|job| job.status.job_id == id)
            .ok_or(Error::NotFound)?;
        edit(job)
    }

    pub fn reading(&self, id: u32) -> Result<(), Error> {
        self.change(id, |job| {
            job.status.phase = ImportPhase::Reading;
            Ok(())
        })
    }

    pub fn set_total(&self, id: u32, total: u32) -> Result<(), Error> {
        self.change(id, |job| {
            job.check_cancelled()?;
            job.status.total = Some(total);
            Ok(())
        })
    }

    pub fn check_cancelled(&self, id: u32) -> Result<(), Error> {
        self.change(id, |job| job.check_cancelled())
    }

    pub fn advance(&self, id: u32) -> Result<(), Error> {
        self.change(id, |job| {
            job.check_cancelled()?;
            job.status.processed += 1;
            Ok(())
        })
    }

    pub fn set_preview(&self, id: u32, batch: ImportBatch) -> Result<(), Error> {
        self.change(id, |job| {
            job.check_cancelled()?;
            job.status.phase = ImportPhase::Preview;
            job.status.summary = Some(batch.summary.clone());
            job.batch = Some(batch);
            Ok(())
        })
    }

    pub fn take_batch(&self, id: u32, skip_conflicts: bool) -> Result<ImportBatch, Error> {
        self.change(id, |job| {
            let summary = job.status.summary.as_ref().ok_or(Error::InvalidRequest)?;
            if job.status.phase != ImportPhase::Preview
                || Some(summary.conflicts) == job.status.total
                || (summary.conflicts > 0 && !skip_conflicts)
            {
                return Err(Error::InvalidRequest);
            }
            let batch = job.batch.take().ok_or(Error::InvalidRequest)?;
            job.status.processed = 0;
            job.status.phase = ImportPhase::Applying;
            Ok(batch)
        })
    }

    pub fn cancel(&self, id: u32) -> Result<ImportStatus, Error> {
        let (status, discarded) = self.change(id, |job| {
            let discarded = match job.status.phase {
                ImportPhase::Preview => {
                    job.status.phase = ImportPhase::Cancelled;
                    job.batch.take()
                }
                ImportPhase::Reading | ImportPhase::Applying => {
                    job.status.phase = ImportPhase::Cancelling;
                    None
                }
                _ => return Err(Error::InvalidRequest),
            };
            Ok((job.status.clone(), discarded))
        })?;
        drop(discarded);
        Ok(status)
    }

    pub fn begin_commit(&self, id: u32) -> Result<(), Error> {
        self.change(id, |job| {
            job.check_cancelled()?;
            job.status.phase = ImportPhase::Committing;
            Ok(())
        })
    }

    pub fn finish(&self, id: u32, result: Result<String, Error>) -> Result<(), Error> {
        self.change(id, |job| {
            match result {
                Ok(imported_at) => {
                    job.status.phase = ImportPhase::Completed;
                    job.status.imported_at = Some(imported_at);
                }
                Err(error)
                    if error == Error::ImportCancelled
                        || job.status.phase == ImportPhase::Cancelling =>
                {
                    job.status.phase = ImportPhase::Cancelled;
                }
                Err(error) => {
                    job.status.phase = ImportPhase::Failed;
                    job.status.error = Some(error);
                }
            }
            Ok(())
        })
    }
}

impl Job {
    fn check_cancelled(&self) -> Result<(), Error> {
        if self.status.phase == ImportPhase::Cancelling {
            return Err(Error::ImportCancelled);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::ImportRecord,
        infrastructure::{local_import::ImportRecords, CatalogRepository},
    };

    fn staged_record(id: &str, payload: &str) -> ImportRecord {
        ImportRecord {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            modified_at: Some("2025-01-01T00:00:00.000000000Z".into()),
            published_at: None,
            withdrawn_at: None,
            aliases: Vec::new(),
            cvss: None,
            payload: payload.into(),
            warnings: 0,
        }
    }

    fn preview(
        imports: &LocalImports,
        id: u32,
        records: Vec<ImportRecord>,
        repo: &CatalogRepository,
    ) {
        imports.set_total(id, records.len() as u32).unwrap();
        let batch = repo
            .preview_import(ImportRecords::Osv(records), || imports.advance(id))
            .unwrap();
        imports.set_preview(id, batch).unwrap();
    }

    #[test]
    fn requires_explicit_conflict_confirmation_and_rejects_cancel_after_commit_starts() {
        let imports = LocalImports::default();
        let id = imports.start(LocalImportSource::Osv).unwrap().job_id;
        assert_eq!(
            imports.start(LocalImportSource::Fstec).err(),
            Some(Error::Busy)
        );
        imports.reading(id).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
        let mut existing = repo
            .preview_import(
                ImportRecords::Osv(vec![staged_record("OSV-1", "initial")]),
                || Ok(()),
            )
            .unwrap();
        repo.apply_import(&mut existing, || Ok(()), || Ok(()))
            .unwrap();
        preview(
            &imports,
            id,
            vec![
                staged_record("OSV-1", "changed"),
                staged_record("OSV-2", ""),
            ],
            &repo,
        );
        assert_eq!(
            imports.take_batch(id, false).err(),
            Some(Error::InvalidRequest)
        );
        assert_eq!(imports.take_batch(id, true).unwrap().summary.new_records, 1);
        imports.begin_commit(id).unwrap();
        assert_eq!(imports.cancel(id).err(), Some(Error::InvalidRequest));
        imports
            .finish(id, Ok("2026-11-23T08:00:00Z".into()))
            .unwrap();
        assert_ne!(imports.start(LocalImportSource::Osv).unwrap().job_id, id);
        assert_eq!(imports.cancel(id).err(), Some(Error::NotFound));
    }

    #[test]
    fn cancellation_before_commit_releases_the_job_for_a_new_import() {
        let imports = LocalImports::default();
        let id = imports.start(LocalImportSource::Osv).unwrap().job_id;
        imports.reading(id).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let repo = CatalogRepository::open(&directory.path().join("catalog.sqlite3")).unwrap();
        preview(&imports, id, vec![staged_record("OSV-1", "")], &repo);
        imports.take_batch(id, false).unwrap();
        imports.cancel(id).unwrap();
        assert_eq!(imports.begin_commit(id), Err(Error::ImportCancelled));
        assert_eq!(
            imports.start(LocalImportSource::Osv).err(),
            Some(Error::Busy)
        );
        imports.finish(id, Err(Error::ImportCancelled)).unwrap();
        assert!(imports.start(LocalImportSource::Osv).is_ok());
    }
}
