use serde::{Deserialize, Serialize};

#[cfg(test)]
use ts_rs::TS;

pub(crate) mod cvss;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
#[repr(u32)]
pub(crate) enum Severity {
    Unknown,
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const BY_RANK: [Self; 6] = [
        Self::Unknown,
        Self::None,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum SourceKind {
    Nvd,
    Osv,
    CisaKev,
    Fstec,
}

impl SourceKind {
    pub const ALL: [Self; 4] = [Self::Nvd, Self::Osv, Self::CisaKev, Self::Fstec];

    pub fn key(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::Osv => "osv",
            Self::CisaKev => "cisa_kev",
            Self::Fstec => "fstec",
        }
    }

    pub fn from_key(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.key() == value)
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum CatalogSort {
    Id,
    Title,
    Severity,
    Updated,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum SortDirection {
    Asc,
    Desc,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum CatalogScope {
    #[default]
    Demo,
    Imported,
}

pub(crate) struct CatalogQuery {
    pub search: String,
    pub severity: Option<Severity>,
    pub source: Option<SourceKind>,
    pub kev: Option<bool>,
    pub sort_by: CatalogSort,
    pub direction: SortDirection,
    pub page: u32,
    pub page_size: u32,
}

pub(crate) struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: Option<u32>,
    pub updated_at: Option<String>,
    pub sources: Vec<SourceKind>,
}

pub(crate) struct CatalogSummary {
    pub total: u32,
    pub critical: u32,
    pub high: u32,
    pub kev: u32,
}

pub(crate) struct CatalogPage {
    pub entries: Vec<CatalogEntry>,
    pub summary: CatalogSummary,
    pub filtered_total: u32,
    pub page: u32,
    pub page_size: u32,
}

pub(crate) struct SourceRecord {
    pub kind: SourceKind,
    pub reference: String,
    pub retrieved_at: String,
    pub cvss: Option<u32>,
    pub cvss_version: Option<String>,
    pub cvss_vector: Option<String>,
}

pub(crate) struct CatalogDetail {
    pub entry: CatalogEntry,
    pub description: String,
    pub published_at: Option<String>,
    pub withdrawn_at: Option<String>,
    pub aliases: Vec<String>,
    pub records: Vec<SourceRecord>,
    pub conflicts: Vec<SourceConflict>,
}

pub(crate) struct SourceConflict {
    pub field: String,
    pub primary_kind: SourceKind,
    pub primary_value: Option<String>,
    pub incoming_kind: SourceKind,
    pub incoming_reference: String,
    pub incoming_value: Option<String>,
    pub observed_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum LocalImportSource {
    Osv,
    Fstec,
}

impl LocalImportSource {
    pub fn key(self) -> &'static str {
        match self {
            Self::Osv => SourceKind::Osv.key(),
            Self::Fstec => SourceKind::Fstec.key(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(TS))]
pub(crate) enum FeedSource {
    Cisa,
    Nvd,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ImportRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    pub modified_at: Option<String>,
    pub published_at: Option<String>,
    pub withdrawn_at: Option<String>,
    pub aliases: Vec<String>,
    pub cvss: Option<cvss::CvssObservation>,
    pub payload: String,
    pub warnings: u32,
}

impl ImportRecord {
    pub fn revision_date(&self) -> Option<&str> {
        self.modified_at.as_deref().or(self.published_at.as_deref())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImportChange {
    New,
    Update,
    Unchanged,
    Conflict,
}

pub(crate) fn valid_cve_id(value: &str) -> bool {
    value
        .strip_prefix("CVE-")
        .and_then(|value| value.split_once('-'))
        .is_some_and(|(year, id)| {
            year.len() == 4
                && (4..=19).contains(&id.len())
                && year.bytes().chain(id.bytes()).all(|ch| ch.is_ascii_digit())
        })
}

pub(crate) fn valid_catalog_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

pub(crate) struct DemoEntry {
    pub id: String,
    pub title: String,
}

pub(crate) struct DemoLimit(u32);

impl DemoLimit {
    pub fn new(value: u32) -> Option<Self> {
        (1..=20).contains(&value).then_some(Self(value))
    }

    pub fn get(&self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::DemoLimit;

    #[test]
    fn demo_limit_checks_both_bounds() {
        for limit in [1, 20] {
            assert_eq!(DemoLimit::new(limit).map(|value| value.get()), Some(limit));
        }
        for limit in [0, 21, u32::MAX] {
            assert!(DemoLimit::new(limit).is_none());
        }
    }
}
