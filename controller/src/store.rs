//! The private data directory is explicit, including in tests. A lock is released
//! by closing its last descriptor, never by unlocking a shared description.
use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

pub use crate::wire::{decode, json_bytes};

#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn init(&self) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)?;
        Ok(())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn exists(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.path(name))?)
    }

    pub fn optional(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(self.path(name)) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.read(name)?)?)
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.path(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        Ok(fs::rename(self.path(from), self.path(to))?)
    }

    pub fn create(&self, name: &str) -> Result<File> {
        Ok(OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path(name))?)
    }

    pub fn save(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let tmp = format!(".pending-{}", random_hex(12)?);
        let mut file = self.create(&tmp)?;
        let write = || -> Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            // SAFETY: into_raw_fd transfers the sole owned descriptor. Check
            // errors on close before publishing the file. Do not retry close.
            if unsafe { libc::close(file.into_raw_fd()) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
            self.rename(&tmp, name)
        };
        let result = write();
        if result.is_err() {
            let _ = self.remove(&tmp);
        }
        result
    }

    pub fn save_json(&self, name: &str, data: &(impl Serialize + ?Sized)) -> Result<()> {
        self.save(name, &json_bytes(data))
    }

    pub fn lock_file(&self, name: &str) -> Result<File> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.path(name))?)
    }

    pub fn lock(&self, name: &str) -> Result<File> {
        let file = self.lock_file(name)?;
        file.lock()?;
        Ok(file)
    }

    pub fn try_lock(&self, name: &str) -> Result<Option<File>> {
        let file = self.lock_file(name)?;
        match crate::platform::try_lock(&file) {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    pub fn read_credential(&self, name: &str) -> Result<String> {
        let bytes = self.read(name)?;
        ensure!(
            bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit),
            "模块凭据损坏"
        );
        Ok(String::from_utf8(bytes)?)
    }

    /// Only called by an operation holding control.lock.
    pub fn credential(&self, name: &str) -> Result<String> {
        match self.read_credential(name) {
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                let key = random_hex(32)?;
                self.save(name, key.as_bytes())?;
                Ok(key)
            }
            other => other,
        }
    }
}

pub fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn random_hex(bytes: usize) -> Result<String> {
    use std::fmt::Write;
    let mut buf = vec![0; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    let mut result = String::with_capacity(bytes * 2);
    for byte in buf {
        write!(result, "{byte:02x}")?;
    }
    Ok(result)
}

#[cfg(test)]
pub struct TestDir {
    pub store: Store,
}

#[cfg(test)]
impl TestDir {
    pub fn new() -> Self {
        let store =
            Store::new(std::env::temp_dir().join(format!("ctl-{}", random_hex(16).unwrap())));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&store.root)
            .unwrap();
        Self { store }
    }
}

#[cfg(test)]
impl Default for TestDir {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.store.root).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_atomic_credential() -> Result<()> {
        let tmp = TestDir::new();
        let s = &tmp.store;
        let key = s.credential("secret")?;
        assert_eq!(key.len(), 64);
        assert_ne!(key, s.credential("mixed.secret")?);
        assert_eq!(key, s.credential("secret")?);
        assert_eq!(
            s.path("secret").metadata()?.permissions().mode() & 0o777,
            0o600
        );
        s.save("secret", b"bad")?;
        assert_eq!(
            s.credential("secret").unwrap_err().to_string(),
            "模块凭据损坏"
        );
        assert_eq!(s.read("secret")?, b"bad");
        fs::create_dir(s.path("occupied"))?;
        assert!(s.save("occupied", b"no").is_err());
        assert!(fs::read_dir(&s.root)?.all(|e| {
            !e.unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b".pending-")
        }));
        Ok(())
    }

    #[test]
    fn duplicate_fd_keeps_lease_until_final_close() -> Result<()> {
        let tmp = TestDir::new();
        let s = &tmp.store;
        let lock = s.lock("supervisor.lock")?;
        let shared = lock.try_clone()?;
        drop(lock);
        assert!(s.try_lock("supervisor.lock")?.is_none());
        drop(shared);
        assert!(s.try_lock("supervisor.lock")?.is_some());
        Ok(())
    }
}
