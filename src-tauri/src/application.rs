use std::{fs, path::PathBuf};

pub(crate) mod feed_jobs;
pub(crate) mod local_import;
pub(crate) mod scheduler;

use crate::{
    contracts::{
        CatalogDetailDto, CatalogEntryDto, CatalogPageDto, CatalogSummaryDto, CisaSummaryDto,
        CommandErrorCode, DemoEntryDto, ListDemoCatalogResponse, NvdHistoryDto, NvdSummaryDto,
        SourceConflictDto, SourceRecordDto,
    },
    domain::{CatalogEntry, CatalogQuery, CatalogScope, DemoLimit, LocalImportSource, SourceKind},
    infrastructure::{
        nvd::{Batch, HistoryCursor},
        CatalogRepository,
    },
};

pub(crate) struct Catalog {
    path: PathBuf,
    demo: Option<CatalogRepository>,
    imported: Option<CatalogRepository>,
}

pub(crate) struct CatalogUnavailable;

impl Catalog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            demo: None,
            imported: None,
        }
    }

    fn repository(
        &mut self,
        scope: CatalogScope,
    ) -> Result<&CatalogRepository, CatalogUnavailable> {
        if matches!(scope, CatalogScope::Imported) {
            return self.imported().map(|repo| &*repo);
        }
        if self.demo.is_none() {
            self.demo = Some(CatalogRepository::in_memory().map_err(|_| CatalogUnavailable)?);
        }
        self.demo.as_ref().ok_or(CatalogUnavailable)
    }

    pub fn imported(&mut self) -> Result<&mut CatalogRepository, CatalogUnavailable> {
        if self.imported.is_none() {
            let directory = self.path.parent().ok_or(CatalogUnavailable)?;
            fs::create_dir_all(directory).map_err(|_| CatalogUnavailable)?;
            self.imported =
                Some(CatalogRepository::open(&self.path).map_err(|_| CatalogUnavailable)?);
        }
        self.imported.as_mut().ok_or(CatalogUnavailable)
    }

    pub fn cisa_summary(&mut self) -> Result<Option<CisaSummaryDto>, CommandErrorCode> {
        self.saved_summary(CatalogRepository::cisa_summary)
    }

    pub fn nvd_summary(&mut self) -> Result<Option<NvdSummaryDto>, CommandErrorCode> {
        self.saved_summary(CatalogRepository::nvd_summary)
    }

    pub fn nvd_history_summary(&mut self) -> Result<Option<NvdHistoryDto>, CommandErrorCode> {
        self.saved_summary(CatalogRepository::nvd_history_summary)
    }

    pub fn ensure_nvd_history(
        &mut self,
        now: time::OffsetDateTime,
    ) -> Result<HistoryCursor, CommandErrorCode> {
        self.imported()
            .map_err(|_| CommandErrorCode::Unavailable)?
            .ensure_nvd_history(now)
    }

    pub fn publish_nvd_history(
        &mut self,
        previous: &HistoryCursor,
        batch: Batch,
        advance: impl Fn() -> Result<(), CommandErrorCode>,
        commit: impl FnOnce() -> Result<(), CommandErrorCode>,
    ) -> Result<HistoryCursor, CommandErrorCode> {
        self.imported()
            .map_err(|_| CommandErrorCode::Unavailable)?
            .publish_nvd_history(previous, batch, advance, commit)
    }

    fn saved_summary<T>(
        &mut self,
        read: impl FnOnce(&CatalogRepository) -> Result<Option<T>, CommandErrorCode>,
    ) -> Result<Option<T>, CommandErrorCode> {
        if self.imported.is_none()
            && !self
                .path
                .try_exists()
                .map_err(|_| CommandErrorCode::Unavailable)?
        {
            return Ok(None);
        }
        read(self.imported().map_err(|_| CommandErrorCode::Unavailable)?)
    }

    pub fn list(
        &mut self,
        limit: DemoLimit,
    ) -> Result<ListDemoCatalogResponse, CatalogUnavailable> {
        let entries = self
            .repository(CatalogScope::Demo)?
            .list(limit)
            .map_err(|_| CatalogUnavailable)?
            .into_iter()
            .map(|entry| DemoEntryDto {
                id: entry.id,
                title: entry.title,
            })
            .collect();
        Ok(ListDemoCatalogResponse { entries })
    }

    pub fn query(
        &mut self,
        scope: CatalogScope,
        query: CatalogQuery,
    ) -> Result<CatalogPageDto, CatalogUnavailable> {
        let repo = self.repository(scope)?;
        let page = repo.query(&query).map_err(|_| CatalogUnavailable)?;
        let (last_osv_import_at, last_fstec_import_at) = match scope {
            CatalogScope::Imported => (
                repo.last_import_at(LocalImportSource::Osv)
                    .map_err(|_| CatalogUnavailable)?,
                repo.last_import_at(LocalImportSource::Fstec)
                    .map_err(|_| CatalogUnavailable)?,
            ),
            CatalogScope::Demo => (None, None),
        };
        Ok(CatalogPageDto {
            entries: page.entries.into_iter().map(entry_dto).collect(),
            summary: CatalogSummaryDto {
                total: page.summary.total,
                critical: page.summary.critical,
                high: page.summary.high,
                kev: page.summary.kev,
            },
            filtered_total: page.filtered_total,
            page: page.page,
            page_size: page.page_size,
            last_osv_import_at,
            last_fstec_import_at,
        })
    }

    pub fn detail(
        &mut self,
        scope: CatalogScope,
        id: &str,
    ) -> Result<Option<CatalogDetailDto>, CatalogUnavailable> {
        let detail = self
            .repository(scope)?
            .detail(id)
            .map_err(|_| CatalogUnavailable)?;
        Ok(detail.map(|detail| CatalogDetailDto {
            entry: entry_dto(detail.entry),
            description: detail.description,
            published_at: detail.published_at,
            withdrawn_at: detail.withdrawn_at,
            aliases: detail.aliases,
            records: detail
                .records
                .into_iter()
                .map(|record| SourceRecordDto {
                    kind: record.kind,
                    reference: record.reference,
                    retrieved_at: record.retrieved_at,
                    cvss: record.cvss.map(cvss_score),
                    cvss_version: record.cvss_version,
                    cvss_vector: record.cvss_vector,
                })
                .collect(),
            conflicts: detail
                .conflicts
                .into_iter()
                .map(|conflict| SourceConflictDto {
                    field: conflict.field,
                    primary_kind: conflict.primary_kind,
                    primary_value: conflict.primary_value,
                    incoming_kind: conflict.incoming_kind,
                    incoming_reference: conflict.incoming_reference,
                    incoming_value: conflict.incoming_value,
                    observed_at: conflict.observed_at,
                })
                .collect(),
        }))
    }
}

fn entry_dto(entry: CatalogEntry) -> CatalogEntryDto {
    CatalogEntryDto {
        id: entry.id,
        title: entry.title,
        severity: entry.severity,
        cvss: entry.cvss.map(cvss_score),
        kev: entry.sources.contains(&SourceKind::CisaKev),
        updated_at: entry.updated_at,
        sources: entry.sources,
    }
}

fn cvss_score(tenths: u32) -> f64 {
    f64::from(tenths) / 10.0
}
