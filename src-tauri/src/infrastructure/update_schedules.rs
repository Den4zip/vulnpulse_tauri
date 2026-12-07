use std::{fs, io::Read, path::PathBuf, sync::Mutex};

use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

use crate::{
    contracts::{CommandErrorCode as Error, UpdateScheduleDto, UpdateSchedulesDto},
    domain::FeedSource,
};

const FILE_LIMIT: u64 = 4 * 1024;
const DEFAULT_INTERVAL_HOURS: u32 = 24;
const MAX_INTERVAL_HOURS: u32 = 168;

pub(crate) struct UpdateSchedules {
    path: PathBuf,
    state: Mutex<Option<ScheduleFile>>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScheduleFile {
    cisa: ScheduleEntry,
    nvd: ScheduleEntry,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScheduleEntry {
    enabled: bool,
    interval_hours: u32,
    next_run_at: Option<String>,
}

impl Default for ScheduleEntry {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: DEFAULT_INTERVAL_HOURS,
            next_run_at: None,
        }
    }
}

impl ScheduleEntry {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=MAX_INTERVAL_HOURS).contains(&self.interval_hours)
            || self.enabled != self.next_run_at.is_some()
        {
            return Err(Error::Unavailable);
        }
        if let Some(next) = &self.next_run_at {
            OffsetDateTime::parse(next, &Rfc3339).map_err(|_| Error::Unavailable)?;
        }
        Ok(())
    }

    fn dto(&self) -> UpdateScheduleDto {
        UpdateScheduleDto {
            enabled: self.enabled,
            interval_hours: self.interval_hours,
            next_run_at: self.next_run_at.clone(),
        }
    }

    fn set(
        &mut self,
        enabled: bool,
        interval_hours: u32,
        now: OffsetDateTime,
    ) -> Result<(), Error> {
        if !(1..=MAX_INTERVAL_HOURS).contains(&interval_hours) {
            return Err(Error::InvalidRequest);
        }
        if enabled {
            if !self.enabled || self.interval_hours != interval_hours {
                self.next_run_at = Some(format_time(next_run(now, interval_hours)?)?);
            }
        } else {
            self.next_run_at = None;
        }
        self.enabled = enabled;
        self.interval_hours = interval_hours;
        self.validate()
    }

    fn is_due(&self, now: OffsetDateTime) -> Result<bool, Error> {
        if !self.enabled {
            return Ok(false);
        }
        let next = self.next_run_at.as_deref().ok_or(Error::Unavailable)?;
        let next = OffsetDateTime::parse(next, &Rfc3339).map_err(|_| Error::Unavailable)?;
        Ok(next <= now)
    }

    fn started(&mut self, now: OffsetDateTime) -> Result<(), Error> {
        if !self.enabled {
            return Ok(());
        }
        self.next_run_at = Some(format_time(next_run(now, self.interval_hours)?)?);
        Ok(())
    }
}

impl UpdateSchedules {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(None),
        }
    }

    pub fn get(&self) -> Result<UpdateSchedulesDto, Error> {
        let mut state = self.state.lock().map_err(unavailable)?;
        let file = self.load(&mut state)?;
        Ok(dto(file))
    }

    pub fn set(
        &self,
        source: FeedSource,
        enabled: bool,
        interval_hours: u32,
        now: OffsetDateTime,
    ) -> Result<UpdateSchedulesDto, Error> {
        let mut state = self.state.lock().map_err(unavailable)?;
        let current = self.load(&mut state)?;
        let mut next = current.clone();
        entry_mut(&mut next, source).set(enabled, interval_hours, now)?;
        persist(&self.path, &next)?;
        *state = Some(next.clone());
        Ok(dto(next))
    }

    pub fn due(&self, now: OffsetDateTime) -> Result<Vec<FeedSource>, Error> {
        let mut state = self.state.lock().map_err(unavailable)?;
        let file = self.load(&mut state)?;
        let mut due = Vec::new();
        for (source, entry) in [(FeedSource::Cisa, &file.cisa), (FeedSource::Nvd, &file.nvd)] {
            if entry.is_due(now)? {
                due.push(source);
            }
        }
        Ok(due)
    }

    pub fn started(&self, source: FeedSource, now: OffsetDateTime) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(unavailable)?;
        let current = self.load(&mut state)?;
        let mut next = current.clone();
        entry_mut(&mut next, source).started(now)?;
        persist(&self.path, &next)?;
        *state = Some(next);
        Ok(())
    }

    fn load(&self, state: &mut Option<ScheduleFile>) -> Result<ScheduleFile, Error> {
        if let Some(file) = state.as_ref() {
            return Ok(file.clone());
        }
        let file = match fs::File::open(&self.path) {
            Ok(file) => {
                let mut data = Vec::new();
                file.take(FILE_LIMIT + 1)
                    .read_to_end(&mut data)
                    .map_err(unavailable)?;
                if data.len() as u64 > FILE_LIMIT {
                    return Err(Error::Unavailable);
                }
                let file: ScheduleFile = serde_json::from_slice(&data).map_err(unavailable)?;
                file.cisa.validate()?;
                file.nvd.validate()?;
                file
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => ScheduleFile::default(),
            Err(_) => return Err(Error::Unavailable),
        };
        *state = Some(file.clone());
        Ok(file)
    }
}

fn entry_mut(file: &mut ScheduleFile, source: FeedSource) -> &mut ScheduleEntry {
    match source {
        FeedSource::Cisa => &mut file.cisa,
        FeedSource::Nvd => &mut file.nvd,
    }
}

fn dto(file: ScheduleFile) -> UpdateSchedulesDto {
    UpdateSchedulesDto {
        cisa: file.cisa.dto(),
        nvd: file.nvd.dto(),
    }
}

fn next_run(now: OffsetDateTime, interval_hours: u32) -> Result<OffsetDateTime, Error> {
    now.checked_add(Duration::hours(i64::from(interval_hours)))
        .ok_or(Error::Unavailable)
}

fn format_time(value: OffsetDateTime) -> Result<String, Error> {
    value.format(&Rfc3339).map_err(|_| Error::Unavailable)
}

fn persist(path: &std::path::Path, file: &ScheduleFile) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::Unavailable)?;
    fs::create_dir_all(parent).map_err(unavailable)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(unavailable)?;
    serde_json::to_writer(temporary.as_file_mut(), file).map_err(unavailable)?;
    temporary.as_file().sync_all().map_err(unavailable)?;
    temporary.persist(path).map_err(unavailable)?;
    Ok(())
}

fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &str) -> OffsetDateTime {
        OffsetDateTime::parse(value, &Rfc3339).unwrap()
    }

    #[test]
    fn defaults_to_disabled_and_persists_reschedules_across_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("update-schedules.json");
        let schedules = UpdateSchedules::new(path.clone());
        let defaults = schedules.get().unwrap();
        assert!(!defaults.cisa.enabled);
        assert!(!defaults.nvd.enabled);
        assert_eq!(defaults.cisa.interval_hours, DEFAULT_INTERVAL_HOURS);
        assert!(defaults.cisa.next_run_at.is_none());
        assert!(!path.exists());

        let start = at("2026-12-06T08:00:00Z");
        let enabled = schedules.set(FeedSource::Cisa, true, 6, start).unwrap();
        assert!(enabled.cisa.enabled);
        assert_eq!(
            enabled.cisa.next_run_at.as_deref(),
            Some("2026-12-06T14:00:00Z")
        );
        assert!(!enabled.nvd.enabled);
        assert!(schedules
            .due(at("2026-12-06T13:59:59Z"))
            .unwrap()
            .is_empty());
        assert_eq!(
            schedules.due(at("2026-12-06T14:00:00Z")).unwrap(),
            [FeedSource::Cisa]
        );

        schedules
            .started(FeedSource::Cisa, at("2026-12-06T14:00:00Z"))
            .unwrap();
        assert!(schedules
            .due(at("2026-12-06T19:59:59Z"))
            .unwrap()
            .is_empty());

        let replayed = UpdateSchedules::new(path.clone()).get().unwrap();
        assert_eq!(
            replayed.cisa.next_run_at.as_deref(),
            Some("2026-12-06T20:00:00Z")
        );

        let rescheduled = schedules
            .set(FeedSource::Cisa, true, 12, at("2026-12-06T20:00:00Z"))
            .unwrap();
        assert_eq!(
            rescheduled.cisa.next_run_at.as_deref(),
            Some("2026-12-07T08:00:00Z")
        );
        let disabled = schedules
            .set(FeedSource::Cisa, false, 12, at("2026-12-07T09:00:00Z"))
            .unwrap();
        assert!(!disabled.cisa.enabled);
        assert!(disabled.cisa.next_run_at.is_none());
        assert!(!UpdateSchedules::new(path).get().unwrap().cisa.enabled);
    }

    #[test]
    fn rejects_invalid_intervals_and_corrupt_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("update-schedules.json");
        let schedules = UpdateSchedules::new(path.clone());
        for interval in [0, MAX_INTERVAL_HOURS + 1] {
            assert_eq!(
                schedules
                    .set(FeedSource::Nvd, true, interval, OffsetDateTime::now_utc())
                    .err(),
                Some(Error::InvalidRequest)
            );
        }
        fs::write(&path, b"malformed").unwrap();
        assert_eq!(
            UpdateSchedules::new(path.clone()).get().err(),
            Some(Error::Unavailable)
        );
        fs::write(
            &path,
            br#"{"cisa":{"enabled":true,"intervalHours":24,"nextRunAt":null},"nvd":{"enabled":false,"intervalHours":24,"nextRunAt":null}}"#,
        )
        .unwrap();
        assert_eq!(
            UpdateSchedules::new(path.clone()).get().err(),
            Some(Error::Unavailable)
        );
        fs::write(
            &path,
            br#"{"cisa":{"enabled":false,"intervalHours":24,"nextRunAt":null,"unknown":true},"nvd":{"enabled":false,"intervalHours":24,"nextRunAt":null}}"#,
        )
        .unwrap();
        assert_eq!(
            UpdateSchedules::new(path).get().err(),
            Some(Error::Unavailable)
        );
    }
}
