use reqwest::header::HeaderValue;
use zeroize::Zeroizing;

use crate::contracts::CommandErrorCode as Error;

const MAX_KEY_BYTES: usize = 256;

pub(crate) fn set(key: Option<Zeroizing<String>>) -> Result<bool, Error> {
    if let Some(key) = &key {
        if !valid(key.as_bytes()) {
            return Err(Error::InvalidNvdKey);
        }
    }
    platform::set(key)
}

pub(crate) use platform::read;

fn valid(key: &[u8]) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES && key.iter().all(u8::is_ascii_graphic)
}

#[cfg(windows)]
mod platform {
    use std::{ptr, slice};

    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_NOT_FOUND},
        Security::Credentials::{
            CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
            CRED_TYPE_GENERIC,
        },
    };
    use zeroize::Zeroize;

    use super::*;

    const TARGET: &str = "ru.vulnpulse.desktop/NVD API key";

    pub(crate) fn set(key: Option<Zeroizing<String>>) -> Result<bool, Error> {
        let target: Vec<_> = TARGET.encode_utf16().chain([0]).collect();
        write(&target, key)
    }

    pub(crate) fn read() -> Result<Option<HeaderValue>, Error> {
        let target: Vec<_> = TARGET.encode_utf16().chain([0]).collect();
        read_target(&target)
    }

    fn write(target: &[u16], key: Option<Zeroizing<String>>) -> Result<bool, Error> {
        let Some(key) = key else {
            // Target is NUL-terminated and remains valid throughout the call.
            return if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0
                || unsafe { GetLastError() } == ERROR_NOT_FOUND
            {
                Ok(false)
            } else {
                Err(Error::NvdCredentialUnavailable)
            };
        };
        let mut bytes = Zeroizing::new(key.as_bytes().to_vec());
        let mut user_name = [u16::from(b'N'), u16::from(b'V'), u16::from(b'D'), 0];
        let entry = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_ptr().cast_mut(),
            CredentialBlobSize: bytes.len() as u32,
            CredentialBlob: bytes.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user_name.as_mut_ptr(),
            ..Default::default()
        };
        // The target, username and mutable blob remain valid during the call.
        if unsafe { CredWriteW(&entry, 0) } != 0 {
            Ok(true)
        } else {
            Err(Error::NvdCredentialUnavailable)
        }
    }

    fn read_target(target: &[u16]) -> Result<Option<HeaderValue>, Error> {
        let mut entry: *mut CREDENTIALW = ptr::null_mut();
        // Target is NUL-terminated and entry is a writable out parameter.
        if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut entry) } == 0 {
            return if unsafe { GetLastError() } == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(Error::NvdCredentialUnavailable)
            };
        }
        // Windows returns a single allocation with the credential and its blob.
        let result = unsafe {
            let entry = &*entry;
            let len = entry.CredentialBlobSize as usize;
            if len == 0 || entry.CredentialBlob.is_null() {
                Err(Error::InvalidNvdKey)
            } else {
                let bytes = slice::from_raw_parts_mut(entry.CredentialBlob, len);
                let result = if valid(bytes) {
                    HeaderValue::from_bytes(bytes).map_err(|_| Error::InvalidNvdKey)
                } else {
                    Err(Error::InvalidNvdKey)
                };
                bytes.zeroize();
                result
            }
        };
        // The credential and blob are no longer borrowed.
        unsafe { CredFree(entry.cast()) };
        let mut header = result?;
        header.set_sensitive(true);
        Ok(Some(header))
    }

    #[cfg(test)]
    #[test]
    fn replaces_and_removes_a_credential_in_the_windows_store() {
        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        let target: Vec<_> = format!("{TARGET}/test/{name}")
            .encode_utf16()
            .chain([0])
            .collect();
        assert!(read_target(&target).unwrap().is_none());
        let result = (|| {
            for fixture in ["fixture-initial", "fixture-replacement"] {
                if !write(&target, Some(Zeroizing::new(fixture.to_owned())))? {
                    return Ok(false);
                }
                let Some(header) = read_target(&target)? else {
                    return Ok(false);
                };
                if !header.is_sensitive() || header != fixture {
                    return Ok(false);
                }
            }
            Ok::<_, Error>(true)
        })();
        let removed = write(&target, None);
        assert_eq!(result, Ok(true));
        assert_eq!(removed, Ok(false));
        assert_eq!(write(&target, None), Ok(false));
        assert!(read_target(&target).unwrap().is_none());
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub(crate) fn read() -> Result<Option<HeaderValue>, Error> {
        Ok(None)
    }

    pub(crate) fn set(_: Option<Zeroizing<String>>) -> Result<bool, Error> {
        Err(Error::NvdCredentialUnavailable)
    }
}
