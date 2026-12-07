use std::{fs, io::Read, path::PathBuf, sync::Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::contracts::CommandErrorCode as Error;

pub(crate) struct NetworkSettings {
    path: PathBuf,
    initialized: Mutex<bool>,
    enabled: watch::Sender<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SettingsFile {
    enabled: bool,
}

impl NetworkSettings {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            initialized: Mutex::new(false),
            enabled: watch::Sender::new(false),
        }
    }

    pub fn watch(&self) -> Result<watch::Receiver<bool>, Error> {
        let mut initialized = self.initialized.lock().map_err(unavailable)?;
        if !*initialized {
            let settings = match fs::File::open(&self.path) {
                Ok(file) => {
                    let mut data = Vec::new();
                    file.take(257).read_to_end(&mut data).map_err(unavailable)?;
                    if data.len() > 256 {
                        return Err(Error::Unavailable);
                    }
                    serde_json::from_slice(&data).map_err(unavailable)?
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    SettingsFile { enabled: false }
                }
                Err(_) => return Err(Error::Unavailable),
            };
            self.enabled.send_replace(settings.enabled);
            *initialized = true;
        }
        Ok(self.enabled.subscribe())
    }

    pub fn set(&self, enabled: bool) -> Result<bool, Error> {
        let mut initialized = self.initialized.lock().map_err(unavailable)?;
        let parent = self.path.parent().ok_or(Error::Unavailable)?;
        fs::create_dir_all(parent).map_err(unavailable)?;
        let mut file = tempfile::NamedTempFile::new_in(parent).map_err(unavailable)?;
        serde_json::to_writer(file.as_file_mut(), &SettingsFile { enabled })
            .map_err(unavailable)?;
        file.as_file().sync_all().map_err(unavailable)?;
        file.persist(&self.path).map_err(unavailable)?;
        self.enabled.send_if_modified(|current| {
            let changed = *current != enabled;
            *current = enabled;
            changed
        });
        *initialized = true;
        Ok(enabled)
    }
}

fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_offline_and_persists_toggle_across_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("network-settings.json");
        let settings = NetworkSettings::new(path.clone());
        let mut receiver = settings.watch().unwrap();
        assert!(!*receiver.borrow());
        assert!(!path.exists());
        assert!(settings.set(true).unwrap());
        assert!(*receiver.borrow_and_update());
        let restarted = NetworkSettings::new(path.clone());
        assert!(*restarted.watch().unwrap().borrow());
        assert!(!restarted.set(false).unwrap());
        assert!(!*NetworkSettings::new(path.clone()).watch().unwrap().borrow());
        fs::write(&path, b"malformed").unwrap();
        assert_eq!(
            NetworkSettings::new(path).watch().err(),
            Some(Error::Unavailable)
        );
    }
}
