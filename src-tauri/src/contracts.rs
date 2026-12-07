use crate::domain::{
    CatalogQuery, CatalogScope, CatalogSort, FeedSource, LocalImportSource, Severity,
    SortDirection, SourceKind,
};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use ts_rs::TS;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct ListDemoCatalogRequest {
    pub limit: u32,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct DemoEntryDto {
    pub id: String,
    pub title: String,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct ListDemoCatalogResponse {
    pub entries: Vec<DemoEntryDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogQueryRequest {
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub scope: Option<CatalogScope>,
    pub search: String,
    pub severity: Option<Severity>,
    pub source: Option<SourceKind>,
    pub kev: Option<bool>,
    pub sort_by: CatalogSort,
    pub direction: SortDirection,
    pub page: u32,
    pub page_size: u32,
}

impl TryFrom<CatalogQueryRequest> for CatalogQuery {
    type Error = CommandErrorCode;

    fn try_from(request: CatalogQueryRequest) -> Result<Self, Self::Error> {
        if request.search.chars().count() > 120
            || request.search.contains('\0')
            || request.page == 0
            || !(1..=100).contains(&request.page_size)
        {
            return Err(CommandErrorCode::InvalidRequest);
        }
        Ok(Self {
            search: request.search.trim().to_lowercase(),
            severity: request.severity,
            source: request.source,
            kev: request.kev,
            sort_by: request.sort_by,
            direction: request.direction,
            page: request.page,
            page_size: request.page_size,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogEntryDto {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub updated_at: Option<String>,
    pub sources: Vec<SourceKind>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogSummaryDto {
    pub total: u32,
    pub critical: u32,
    pub high: u32,
    pub kev: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogPageDto {
    pub entries: Vec<CatalogEntryDto>,
    pub summary: CatalogSummaryDto,
    pub filtered_total: u32,
    pub page: u32,
    pub page_size: u32,
    pub last_osv_import_at: Option<String>,
    pub last_fstec_import_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogDetailRequest {
    pub id: String,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub scope: Option<CatalogScope>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct SourceRecordDto {
    pub kind: SourceKind,
    pub reference: String,
    pub retrieved_at: String,
    pub cvss: Option<f64>,
    pub cvss_version: Option<String>,
    pub cvss_vector: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct SourceConflictDto {
    pub field: String,
    pub primary_kind: SourceKind,
    pub primary_value: Option<String>,
    pub incoming_kind: SourceKind,
    pub incoming_reference: String,
    pub incoming_value: Option<String>,
    pub observed_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CatalogDetailDto {
    pub entry: CatalogEntryDto,
    pub description: String,
    pub published_at: Option<String>,
    pub withdrawn_at: Option<String>,
    pub aliases: Vec<String>,
    pub records: Vec<SourceRecordDto>,
    pub conflicts: Vec<SourceConflictDto>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum CommandErrorCode {
    InvalidRequest,
    Busy,
    Unavailable,
    NotFound,
    FileUnreadable,
    InvalidOsv,
    OsvLimit,
    DuplicateOsvId,
    InvalidFstec,
    FstecLimit,
    DuplicateFstecId,
    ImportCancelled,
    ImportChanged,
    NetworkDisabled,
    FeedUnavailable,
    FeedTimeout,
    FeedRateLimited,
    FeedLimit,
    InvalidCisaFeed,
    StaleCisaFeed,
    InvalidNvdFeed,
    InvalidNvdKey,
    NvdCredentialUnavailable,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum ImportPhase {
    Choosing,
    Reading,
    Preview,
    Applying,
    Cancelling,
    Committing,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct ImportSummary {
    pub new_records: u32,
    pub updates: u32,
    pub unchanged: u32,
    pub conflicts: u32,
    pub conflict_ids: Vec<String>,
    pub warnings: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct ImportStatus {
    pub job_id: u32,
    pub source: LocalImportSource,
    pub phase: ImportPhase,
    pub processed: u32,
    pub total: Option<u32>,
    pub summary: Option<ImportSummary>,
    pub imported_at: Option<String>,
    pub error: Option<CommandErrorCode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct ApplyImportRequest {
    pub job_id: u32,
    pub skip_conflicts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum FeedPhase {
    Downloading,
    Validating,
    Applying,
    Committing,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct FeedJobDto {
    pub job_id: u32,
    pub phase: FeedPhase,
    pub processed: u32,
    pub total: Option<u32>,
    pub error: Option<CommandErrorCode>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CisaSummaryDto {
    pub version: String,
    pub released_at: String,
    pub checked_at: String,
    pub count: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct NvdSummaryDto {
    pub covered_from: String,
    pub covered_until: String,
    pub checked_at: String,
    pub received: u32,
    pub applied: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct NvdHistoryDto {
    pub started_from: String,
    pub next_from: String,
    pub target_until: String,
    pub completed_windows: u32,
    pub total_windows: u32,
    pub received: u32,
    pub applied: u32,
    pub updated_at: String,
    pub completed_at: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct UpdateScheduleDto {
    pub enabled: bool,
    pub interval_hours: u32,
    pub next_run_at: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct UpdateSchedulesDto {
    pub cisa: UpdateScheduleDto,
    pub nvd: UpdateScheduleDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(test, derive(TS))]
pub(crate) struct SetUpdateScheduleRequest {
    pub source: FeedSource,
    pub enabled: bool,
    pub interval_hours: u32,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(TS))]
pub(crate) struct CommandError {
    pub code: CommandErrorCode,
}

impl From<CommandErrorCode> for CommandError {
    fn from(code: CommandErrorCode) -> Self {
        Self { code }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use super::*;

    fn declarations() -> String {
        let types = [
            ListDemoCatalogRequest::decl(),
            DemoEntryDto::decl(),
            ListDemoCatalogResponse::decl(),
            Severity::decl(),
            SourceKind::decl(),
            CatalogScope::decl(),
            CatalogSort::decl(),
            SortDirection::decl(),
            CatalogQueryRequest::decl(),
            CatalogEntryDto::decl(),
            CatalogSummaryDto::decl(),
            CatalogPageDto::decl(),
            CatalogDetailRequest::decl(),
            SourceRecordDto::decl(),
            SourceConflictDto::decl(),
            CatalogDetailDto::decl(),
            CommandErrorCode::decl(),
            CommandError::decl(),
            ImportPhase::decl(),
            LocalImportSource::decl(),
            ImportSummary::decl(),
            ImportStatus::decl(),
            ApplyImportRequest::decl(),
            FeedPhase::decl(),
            FeedJobDto::decl(),
            CisaSummaryDto::decl(),
            NvdSummaryDto::decl(),
            NvdHistoryDto::decl(),
            UpdateScheduleDto::decl(),
            UpdateSchedulesDto::decl(),
            FeedSource::decl(),
            SetUpdateScheduleRequest::decl(),
        ];
        format!(
            "// Generated by npm run contracts:generate.\n\nexport {}\n",
            types.join("\n\nexport ")
        )
    }

    fn output_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src/generated/contracts.ts")
    }

    #[test]
    fn typescript_contracts_are_current() {
        let current = fs::read_to_string(output_path()).expect("run npm run contracts:generate");
        assert_eq!(
            current.replace("\r\n", "\n"),
            declarations(),
            "run npm run contracts:generate"
        );
    }

    #[test]
    #[ignore = "run explicitly to update the checked-in TypeScript declarations"]
    fn generate_typescript_contracts() {
        let path = output_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, declarations()).unwrap();
    }
}
