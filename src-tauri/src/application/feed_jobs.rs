use std::sync::Mutex;

use tokio::sync::watch;

use crate::contracts::{CommandErrorCode as Error, FeedJobDto, FeedPhase};

#[derive(Default)]
pub(crate) struct FeedJobs(Mutex<Option<Job>>);

struct Job {
    status: FeedJobDto,
    cancelled: watch::Sender<bool>,
}

fn active(phase: FeedPhase) -> bool {
    matches!(
        phase,
        FeedPhase::Downloading
            | FeedPhase::Validating
            | FeedPhase::Applying
            | FeedPhase::Committing
    )
}

pub(crate) fn check_network(enabled: &watch::Receiver<bool>) -> Result<(), Error> {
    if !*enabled.borrow() || enabled.has_changed().unwrap_or(true) {
        return Err(Error::NetworkDisabled);
    }
    Ok(())
}

impl FeedJobs {
    pub fn start(&self) -> Result<(FeedJobDto, watch::Receiver<bool>), Error> {
        let mut current = self.0.lock().map_err(|_| Error::Unavailable)?;
        let job_id = match &*current {
            Some(job) if active(job.status.phase) => return Err(Error::Busy),
            Some(job) => job.status.job_id.checked_add(1).ok_or(Error::Unavailable)?,
            None => 1,
        };
        let status = FeedJobDto {
            job_id,
            phase: FeedPhase::Downloading,
            processed: 0,
            total: None,
            error: None,
        };
        let (cancelled, signal) = watch::channel(false);
        *current = Some(Job {
            status: status.clone(),
            cancelled,
        });
        Ok((status, signal))
    }

    pub fn current(&self) -> Result<Option<FeedJobDto>, Error> {
        let current = self.0.lock().map_err(|_| Error::Unavailable)?;
        Ok(current.as_ref().map(|job| job.status.clone()))
    }

    pub fn is_active(&self) -> Result<bool, Error> {
        let current = self.0.lock().map_err(|_| Error::Unavailable)?;
        Ok(current.as_ref().is_some_and(|job| active(job.status.phase)))
    }

    fn edit<T>(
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

    pub fn cancel(&self, id: u32) -> Result<(), Error> {
        self.edit(id, |job| {
            if !active(job.status.phase) || job.status.phase == FeedPhase::Committing {
                return Err(Error::InvalidRequest);
            }
            job.cancelled.send_replace(true);
            Ok(())
        })
    }

    pub fn check(&self, id: u32) -> Result<(), Error> {
        self.edit(id, |job| job.check())
    }

    pub fn phase(&self, id: u32, phase: FeedPhase, total: Option<u32>) -> Result<(), Error> {
        self.edit(id, |job| {
            job.check()?;
            job.status.phase = phase;
            job.status.total = total;
            if matches!(phase, FeedPhase::Downloading | FeedPhase::Applying) {
                job.status.processed = 0;
            }
            Ok(())
        })
    }

    pub fn downloaded(&self, id: u32, count: u32, total: u32) -> Result<(), Error> {
        self.edit(id, |job| {
            job.check()?;
            job.status.processed = count;
            job.status.total = Some(total);
            Ok(())
        })
    }

    pub fn advance(&self, id: u32) -> Result<(), Error> {
        self.edit(id, |job| {
            job.check()?;
            job.status.processed += 1;
            Ok(())
        })
    }

    pub fn finish(&self, id: u32, result: Result<(), Error>) -> Result<(), Error> {
        self.edit(id, |job| {
            match result {
                Ok(()) => {
                    job.status.phase = FeedPhase::Completed;
                    job.status.processed = job.status.total.unwrap_or_default();
                }
                Err(error) if error == Error::ImportCancelled || *job.cancelled.borrow() => {
                    job.status.phase = FeedPhase::Cancelled;
                }
                Err(error) => {
                    job.status.phase = FeedPhase::Failed;
                    job.status.error = Some(error);
                }
            }
            Ok(())
        })
    }
}

impl Job {
    fn check(&self) -> Result<(), Error> {
        if *self.cancelled.borrow() {
            Err(Error::ImportCancelled)
        } else {
            Ok(())
        }
    }
}
