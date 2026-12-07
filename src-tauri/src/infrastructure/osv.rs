use std::{
    collections::HashSet,
    fs::{self, File},
    io::Read,
    path::Path,
};

use serde::{
    de::{self, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{value::RawValue, Value};
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};

use crate::{
    contracts::CommandErrorCode,
    domain::{
        cvss::{parse_vector, CvssObservation, CvssVersion},
        valid_catalog_id, ImportRecord,
    },
};

const FILE_LIMIT: usize = 16 * 1024 * 1024;
const RECORD_LIMIT: usize = 1024 * 1024;
const BATCH_LIMIT: usize = 5_000;
const ALIAS_LIMIT: usize = 256;

#[derive(Deserialize)]
struct OsvInput {
    id: String,
    modified: String,
    published: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    summary: Option<String>,
    details: Option<String>,
}

#[derive(Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

pub(super) fn timestamp(date: OffsetDateTime) -> Result<String, CommandErrorCode> {
    date.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
    ))
    .map_err(|_| CommandErrorCode::InvalidOsv)
}

fn parse_date(value: &str) -> Result<String, CommandErrorCode> {
    if !value.ends_with('Z') || value.len() > 30 {
        return Err(CommandErrorCode::InvalidOsv);
    }
    let date = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| CommandErrorCode::InvalidOsv)?;
    timestamp(date)
}

pub(crate) fn read_file(
    path: &Path,
    check_cancelled: impl Fn() -> Result<(), CommandErrorCode>,
) -> Result<Vec<ImportRecord>, CommandErrorCode> {
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(CommandErrorCode::InvalidOsv);
    }
    let unreadable = |_| CommandErrorCode::FileUnreadable;
    let path = fs::canonicalize(path).map_err(unreadable)?;
    let metadata = fs::metadata(&path).map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(CommandErrorCode::FileUnreadable);
    }
    if metadata.len() > FILE_LIMIT as u64 {
        return Err(CommandErrorCode::OsvLimit);
    }
    let mut file = File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(CommandErrorCode::FileUnreadable);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut chunk = [0; 64 * 1024];
    loop {
        check_cancelled()?;
        let len = file.read(&mut chunk).map_err(unreadable)?;
        if len == 0 {
            break;
        }
        if bytes.len() + len > FILE_LIMIT {
            return Err(CommandErrorCode::OsvLimit);
        }
        bytes.extend_from_slice(&chunk[..len]);
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    parse(bytes, check_cancelled)
}

fn parse(
    bytes: &[u8],
    check_cancelled: impl Fn() -> Result<(), CommandErrorCode>,
) -> Result<Vec<ImportRecord>, CommandErrorCode> {
    let mut records = Vec::new();
    let mut ids = HashSet::new();
    let mut push = |raw: &RawValue| {
        check_cancelled()?;
        if records.len() == BATCH_LIMIT {
            return Err(CommandErrorCode::OsvLimit);
        }
        let record = parse_record(raw)?;
        if !ids.insert(record.id.clone()) {
            return Err(CommandErrorCode::DuplicateOsvId);
        }
        records.push(record);
        Ok(())
    };
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let syntax = |_| CommandErrorCode::InvalidOsv;
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'[') {
        let mut error = None;
        let parsed = parser.deserialize_seq(OsvBatch(|raw: &RawValue| {
            let result = push(raw);
            error = result.err();
            result
        }));
        parsed.map_err(|_| error.unwrap_or(CommandErrorCode::InvalidOsv))?;
    } else {
        push(<&RawValue>::deserialize(&mut parser).map_err(syntax)?)?;
    }
    parser.end().map_err(syntax)?;
    if records.is_empty() {
        return Err(CommandErrorCode::InvalidOsv);
    }
    Ok(records)
}

struct OsvBatch<F>(F);

impl<'de, F> Visitor<'de> for OsvBatch<F>
where
    F: FnMut(&RawValue) -> Result<(), CommandErrorCode>,
{
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array of OSV records")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut sequence: A) -> Result<(), A::Error> {
        while let Some(raw) = sequence.next_element::<&RawValue>()? {
            (self.0)(raw).map_err(|_| de::Error::custom("invalid OSV record"))?;
        }
        Ok(())
    }
}

fn parse_record(raw: &RawValue) -> Result<ImportRecord, CommandErrorCode> {
    if raw.get().len() > RECORD_LIMIT {
        return Err(CommandErrorCode::OsvLimit);
    }
    let invalid = |_| CommandErrorCode::InvalidOsv;
    // A struct's serde sequence representation isn't an OSV record.
    if !raw.get().starts_with('{') {
        return Err(CommandErrorCode::InvalidOsv);
    }
    let input: OsvInput = serde_json::from_str(raw.get()).map_err(invalid)?;
    if input.aliases.len() > ALIAS_LIMIT {
        return Err(CommandErrorCode::OsvLimit);
    }
    if !valid_catalog_id(&input.id) || input.aliases.iter().any(|alias| !valid_catalog_id(alias)) {
        return Err(CommandErrorCode::InvalidOsv);
    }
    let mut payload: Value = serde_json::from_str(raw.get()).map_err(invalid)?;
    payload.sort_all_objects();
    let mut aliases = input.aliases;
    aliases.sort_unstable();
    aliases.dedup();
    aliases.retain(|alias| alias != &input.id);
    let mut warnings = 0;
    let cvss = parse_severities(&input.severity, &mut warnings);
    Ok(ImportRecord {
        title: input
            .summary
            .filter(|summary| !summary.trim().is_empty())
            .unwrap_or_else(|| input.id.clone()),
        id: input.id,
        description: input.details.unwrap_or_default(),
        modified_at: Some(parse_date(&input.modified)?),
        published_at: input.published.as_deref().map(parse_date).transpose()?,
        withdrawn_at: input.withdrawn.as_deref().map(parse_date).transpose()?,
        aliases,
        cvss,
        payload: payload.to_string(),
        warnings,
    })
}

fn parse_severities(severities: &[OsvSeverity], warnings: &mut u32) -> Option<CvssObservation> {
    let mut candidates = Vec::new();
    for severity in severities {
        let fallback = match severity.kind.as_str() {
            "CVSS_V2" => CvssVersion::V2,
            "CVSS_V3" => CvssVersion::V3_0,
            "CVSS_V4" => CvssVersion::V4,
            _ => {
                *warnings += 1;
                continue;
            }
        };
        match parse_vector(&severity.score, fallback) {
            Ok(observation) => candidates.push(observation),
            Err(()) => *warnings += 1,
        }
    }
    candidates
        .into_iter()
        .min_by_key(|observation| match observation.version.as_str() {
            "3.1" => 0,
            "3.0" => 1,
            "2.0" => 2,
            _ => 3,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use CommandErrorCode as Error;

    const RECORD: &str = r#"{"id":"x_example", "modified":"2025-01-01T00:00:00Z", "aliases":["CVE-2099-0001","CVE-2099-0001"]}"#;

    #[test]
    fn reads_json_with_bom_and_uses_id_as_title() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("feed.JSON");
        fs::write(&path, format!("\u{feff}[{RECORD}]")).unwrap();
        let records = read_file(&path, || Ok(())).unwrap();
        assert_eq!(records[0].title, "x_example");
        assert_eq!(records[0].aliases, ["CVE-2099-0001"]);
        assert_eq!(
            read_file(&path, || Err(Error::ImportCancelled)).err(),
            Some(Error::ImportCancelled)
        );
        File::create(&path)
            .unwrap()
            .set_len(FILE_LIMIT as u64 + 1)
            .unwrap();
        assert_eq!(read_file(&path, || Ok(())).err(), Some(Error::OsvLimit));
    }

    #[test]
    fn rejects_duplicate_invalid_and_oversize_records() {
        let duplicate = format!("[{RECORD},{RECORD}]");
        assert_eq!(
            parse(duplicate.as_bytes(), || Ok(())).err(),
            Some(Error::DuplicateOsvId)
        );
        for invalid in [
            "[]",
            "[[]]",
            "{}",
            r#"{"id":"x/example","modified":"last year"}"#,
            r#"{"id":"OSV-1","modified":"2025-01-01T00:00:00+00:00"}"#,
        ] {
            assert_eq!(
                parse(invalid.as_bytes(), || Ok(())).err(),
                Some(Error::InvalidOsv)
            );
        }
        let large = format!(
            r#"{{"id":"OSV-1","modified":"2025-01-01T00:00:00Z","details":"{}"}}"#,
            "a".repeat(RECORD_LIMIT)
        );
        assert_eq!(
            parse(large.as_bytes(), || Ok(())).err(),
            Some(Error::OsvLimit)
        );
    }

    #[test]
    fn parses_cvss_severity_and_warns_about_invalid_vectors() {
        let valid = parse(
            br#"[{"id":"OSV-CVSS","modified":"2025-01-01T00:00:00Z",
                 "severity":[{"type":"CVSS_V3",
                   "score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]"#,
            || Ok(()),
        )
        .unwrap();
        let cvss = valid[0].cvss.as_ref().unwrap();
        assert_eq!(cvss.score, Some(98));
        assert_eq!(cvss.version, "3.1");
        assert_eq!(valid[0].warnings, 0);

        let invalid = parse(
            br#"[{"id":"OSV-CVSS","modified":"2025-01-01T00:00:00Z",
                 "severity":[{"type":"CVSS_V3","score":"not-a-vector"}]}]"#,
            || Ok(()),
        )
        .unwrap();
        assert!(invalid[0].cvss.is_none());
        assert_eq!(invalid[0].warnings, 1);
    }
}
