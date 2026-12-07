use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::Path,
};

use flate2::read::MultiGzDecoder;
use quick_xml::{events::Event, Reader, Writer, XmlVersion};
use time::{macros::format_description, Date};

use crate::{
    contracts::CommandErrorCode as Error,
    domain::{
        cvss::{parse_vector, CvssObservation, CvssVersion},
        ImportRecord,
    },
};

const GZIP_LIMIT: u64 = 64 * 1024 * 1024;
const XML_LIMIT: u64 = 1024 * 1024 * 1024;
const RECORD_LIMIT: u64 = 2 * 1024 * 1024;
const BATCH_LIMIT: usize = 150_000;
const ALIAS_LIMIT: usize = 100;
const DEPTH_LIMIT: usize = 32;

pub(super) fn read_file(
    path: &Path,
    check_cancelled: impl Fn() -> Result<(), Error>,
    push: impl FnMut(ImportRecord) -> Result<(), Error>,
) -> Result<(), Error> {
    let extension = path.extension().and_then(|ext| ext.to_str());
    let gzip = match extension.map(str::to_ascii_lowercase).as_deref() {
        Some("xml") => false,
        Some("gz")
            if path
                .file_stem()
                .and_then(|stem| Path::new(stem).extension())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xml")) =>
        {
            true
        }
        _ => return Err(Error::InvalidFstec),
    };
    let limit = if gzip { GZIP_LIMIT } else { XML_LIMIT };
    let unreadable = |_| Error::FileUnreadable;
    let path = fs::canonicalize(path).map_err(unreadable)?;
    let metadata = fs::metadata(&path).map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(Error::FileUnreadable);
    }
    if metadata.len() > limit {
        return Err(Error::FstecLimit);
    }
    let file = File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(Error::FileUnreadable);
    }
    let mut input = file.take(limit + 1);
    let result = if gzip {
        parse(
            BufReader::new(MultiGzDecoder::new(&mut input).take(XML_LIMIT + 1)),
            check_cancelled,
            push,
        )
    } else {
        parse(BufReader::new(&mut input), check_cancelled, push)
    };
    if input.limit() == 0 {
        return Err(Error::FstecLimit);
    }
    result
}

fn parse(
    input: impl BufRead,
    check_cancelled: impl Fn() -> Result<(), Error>,
    mut push: impl FnMut(ImportRecord) -> Result<(), Error>,
) -> Result<(), Error> {
    // Limit the reader before it can allocate space for a single oversized token.
    let mut reader = Reader::from_reader(input.take(RECORD_LIMIT + 1));
    reader.config_mut().enable_all_checks(true);
    let mut buffer = Vec::new();
    let mut ids = HashSet::new();
    let mut depth = 0;
    let mut root_seen = false;
    let mut first_event = true;
    let mut record: Option<(u64, Record)> = None;
    loop {
        check_cancelled()?;
        let start = reader.buffer_position();
        reader.get_mut().set_limit(RECORD_LIMIT + 1);
        let event = reader.read_event_into(&mut buffer);
        let position = reader.buffer_position();
        if reader.get_ref().limit() == 0
            || position > XML_LIMIT
            || record
                .as_ref()
                .is_some_and(|(offset, _)| position - offset > RECORD_LIMIT)
        {
            return Err(Error::FstecLimit);
        }
        let event = event.map_err(invalid)?;
        xml_chars(&event)?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                depth += 1;
                if depth > DEPTH_LIMIT {
                    return Err(Error::FstecLimit);
                }
                let name = tag.name();
                let name = name.as_ref();
                let mut cve = false;
                let mut score = None;
                for attr in tag.attributes() {
                    let attr = attr.map_err(invalid)?;
                    let value = attr
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(invalid)?;
                    xml_chars(&value)?;
                    cve |= attr.key.as_ref() == "type" && value.eq_ignore_ascii_case("CVE");
                    if attr.key.as_ref() == "score" {
                        score = Some(value.into_owned());
                    }
                }
                match depth {
                    1 if !root_seen && name == "vulnerabilities" => root_seen = true,
                    2 if name == "vul" => record = Some((start, Record::default())),
                    1 | 2 => return Err(Error::InvalidFstec),
                    _ => {}
                }
                if let Some((_, record)) = &mut record {
                    record.start(depth, name, cve, score.as_deref())?;
                }
            }
            Event::Decl(decl)
                if first_event
                    && decl.version().map_err(invalid)? == "1.0"
                    && decl
                        .encoding()
                        .transpose()
                        .map_err(invalid)?
                        .is_none_or(|value| value.eq_ignore_ascii_case("UTF-8")) => {}
            Event::Text(text) => {
                if text.contains("]]>") {
                    return Err(Error::InvalidFstec);
                }
                if let Some((_, record)) = &mut record {
                    record.text(&text.xml10_content());
                } else if !text.bytes().all(xml_space) {
                    return Err(Error::InvalidFstec);
                }
            }
            Event::CData(text) if record.is_some() => {
                if let Some((_, record)) = &mut record {
                    record.text(&text.xml10_content());
                }
            }
            Event::GeneralRef(reference) if record.is_some() => {
                let ch = match reference.as_ref() {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "apos" => '\'',
                    "quot" => '"',
                    _ => reference
                        .resolve_char_ref()
                        .map_err(invalid)?
                        .ok_or(Error::InvalidFstec)?,
                };
                let mut bytes = [0; 4];
                let text = ch.encode_utf8(&mut bytes);
                xml_chars(text)?;
                if let Some((_, record)) = &mut record {
                    record.text(text);
                }
            }
            Event::End(_) if depth > 0 => {}
            Event::Comment(_) => {}
            Event::Eof if depth == 0 && root_seen && !ids.is_empty() => return Ok(()),
            _ => return Err(Error::InvalidFstec),
        }
        let closing = matches!(event, Event::End(_) | Event::Empty(_));
        if let Some((_, record)) = &mut record {
            record.xml.write_event(event).map_err(invalid)?;
            if closing {
                record.end(depth)?;
            }
        }
        if closing {
            if depth == 2 {
                let (_, record) = record.take().ok_or(Error::InvalidFstec)?;
                let record = record.finish()?;
                if ids.len() == BATCH_LIMIT {
                    return Err(Error::FstecLimit);
                }
                if !ids.insert(record.id.clone()) {
                    return Err(Error::DuplicateFstecId);
                }
                push(record)?;
            }
            depth -= 1;
        }
        first_event = false;
        buffer.clear();
    }
}

fn invalid<T>(_: T) -> Error {
    Error::InvalidFstec
}

fn xml_chars(text: &str) -> Result<(), Error> {
    if text.chars().any(|ch| !matches!(ch, '\t' | '\r' | '\n' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')) {
        return Err(Error::InvalidFstec);
    }
    Ok(())
}

fn xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

#[derive(Clone, Copy)]
enum Field {
    Id,
    Name,
    Description,
    Published,
    Modified,
    Cve,
    CvssVector,
}

struct Record {
    xml: Writer<Vec<u8>>,
    id: Option<String>,
    title: Option<String>,
    description: Option<String>,
    published: Option<String>,
    modified: Option<String>,
    aliases: BTreeSet<String>,
    field: Option<(Field, String)>,
    in_identifiers: bool,
    cvss: Option<CvssObservation>,
    cvss_container: Option<CvssVersion>,
    cvss_declared_score: Option<u32>,
    warnings: u32,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            xml: Writer::new(Vec::new()),
            id: None,
            title: None,
            description: None,
            published: None,
            modified: None,
            aliases: BTreeSet::new(),
            field: None,
            in_identifiers: false,
            cvss: None,
            cvss_container: None,
            cvss_declared_score: None,
            warnings: 0,
        }
    }
}

impl Record {
    fn start(
        &mut self,
        depth: usize,
        name: &str,
        cve: bool,
        score: Option<&str>,
    ) -> Result<(), Error> {
        if self.field.is_some() {
            return Err(Error::InvalidFstec);
        }
        if depth == 3 {
            self.cvss_container = match name {
                "cvss" => Some(CvssVersion::V2),
                "cvss3" => Some(CvssVersion::V3_1),
                "cvss4" => Some(CvssVersion::V4),
                _ => None,
            };
        }
        let field = match (depth, name) {
            (3, "identifier") => Some(Field::Id),
            (3, "name") => Some(Field::Name),
            (3, "description") => Some(Field::Description),
            (3, "publication_date") => Some(Field::Published),
            (3, "last_upd_date") => Some(Field::Modified),
            (4, "identifier") if self.in_identifiers && cve => Some(Field::Cve),
            (4, "vector") if self.cvss_container.is_some() => {
                self.cvss_declared_score = score.and_then(parse_score);
                if score.is_some() && self.cvss_declared_score.is_none() {
                    self.warnings += 1;
                }
                Some(Field::CvssVector)
            }
            _ => None,
        };
        self.in_identifiers |= depth == 3 && name == "identifiers";
        self.field = field.map(|field| (field, String::new()));
        Ok(())
    }

    fn text(&mut self, text: &str) {
        if let Some((_, value)) = &mut self.field {
            value.push_str(text);
        }
    }

    fn end(&mut self, depth: usize) -> Result<(), Error> {
        if depth == 3 {
            self.in_identifiers = false;
            self.cvss_container = None;
        }
        let Some((field, value)) = self.field.take() else {
            return Ok(());
        };
        let value = value.trim();
        if matches!(field, Field::CvssVector) {
            let fallback = self.cvss_container.ok_or(Error::InvalidFstec)?;
            let declared = self.cvss_declared_score.take();
            if value.is_empty() {
                if declared.is_some_and(|score| score > 0) {
                    self.warnings += 1;
                }
                return Ok(());
            }
            match parse_vector(value, fallback) {
                Ok(mut observation) => {
                    if let Some(declared) = declared {
                        if observation.score.is_some_and(|score| score != declared) {
                            self.warnings += 1;
                        } else if observation.score.is_none() {
                            observation.score = Some(declared);
                        }
                    }
                    self.cvss = prefer_cvss(self.cvss.take(), observation);
                }
                Err(()) => {
                    self.cvss_declared_score = None;
                    self.warnings += 1;
                }
            }
            return Ok(());
        }
        let target = match field {
            Field::Id => &mut self.id,
            Field::Name => &mut self.title,
            Field::Description => &mut self.description,
            Field::Published => &mut self.published,
            Field::Modified => &mut self.modified,
            Field::Cve => {
                let value = value.to_ascii_uppercase();
                if valid_numbered_id(&value, "CVE-", 4..=19) {
                    self.aliases.insert(value);
                    if self.aliases.len() > ALIAS_LIMIT {
                        return Err(Error::FstecLimit);
                    }
                } else {
                    self.warnings += 1;
                }
                return Ok(());
            }
            Field::CvssVector => unreachable!(),
        };
        if target.replace(value.into()).is_some() {
            return Err(Error::InvalidFstec);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<ImportRecord, Error> {
        let id = self
            .id
            .filter(|value| valid_numbered_id(value, "BDU:", 5..=10))
            .ok_or(Error::InvalidFstec)?;
        let title = self
            .title
            .filter(|value| !value.is_empty() && value.len() <= 65_536)
            .ok_or(Error::InvalidFstec)?;
        let published_at = date(self.published, &mut self.warnings);
        let modified_at = date(self.modified, &mut self.warnings);
        Ok(ImportRecord {
            id,
            title,
            description: self.description.unwrap_or_default(),
            published_at,
            modified_at,
            withdrawn_at: None,
            aliases: self.aliases.into_iter().collect(),
            cvss: self.cvss,
            payload: String::from_utf8(self.xml.into_inner()).map_err(invalid)?,
            warnings: self.warnings,
        })
    }
}

fn parse_score(value: &str) -> Option<u32> {
    value
        .replace(',', ".")
        .parse::<f64>()
        .ok()
        .filter(|score| (0.0..=10.0).contains(score))
        .map(|score| (score * 10.0).round() as u32)
}

fn prefer_cvss(
    current: Option<CvssObservation>,
    candidate: CvssObservation,
) -> Option<CvssObservation> {
    let rank = |observation: &CvssObservation| match observation.version.as_str() {
        "3.1" => 3,
        "3.0" => 2,
        "2.0" => 1,
        _ => 0,
    };
    match current {
        Some(current) if rank(&current) >= rank(&candidate) => Some(current),
        _ => Some(candidate),
    }
}

fn valid_numbered_id(value: &str, prefix: &str, length: std::ops::RangeInclusive<usize>) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|value| value.split_once('-'))
        .is_some_and(|(year, number)| {
            year.len() == 4
                && length.contains(&number.len())
                && year
                    .bytes()
                    .chain(number.bytes())
                    .all(|byte| byte.is_ascii_digit())
        })
}

fn date(value: Option<String>, warnings: &mut u32) -> Option<String> {
    let value = value.filter(|value| !value.is_empty())?;
    let date = Date::parse(&value, format_description!("[day].[month].[year]"))
        .or_else(|_| Date::parse(&value, format_description!("[year]-[month]-[day]")));
    match date {
        Ok(date) if date.year() > 0 => Some(date.to_string()),
        _ => {
            *warnings += 1;
            None
        }
    }
}
