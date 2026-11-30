// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Owner-only (`0600`) credential file store for unattended desktop and CLI runs.
//!
//! Activated when `MAILCRAFT_CREDENTIALS_FILE` names a path, or (outside unit tests) when
//! `~/.config/candlefish/mailcraft/credentials.json` already exists on disk. Symlinks and any
//! Unix file accessible to group or other (`mode & 0o077 != 0`) are refused without echoing file
//! contents or secrets.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::{SecretError, SecretStore, legacy_secret_key, secret_key};

const MAX_FILE_BYTES: u64 = 1_048_576;
const MAX_SECRET_CHARS: usize = 16_000;

/// A credential store backed by an owner-only (`0600`) JSON object (`key -> secret`).
pub struct FileSecretStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileSecretStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path, lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Resolve an explicit `MAILCRAFT_CREDENTIALS_FILE` override or, outside tests, an existing
    /// `~/.config/candlefish/mailcraft/credentials.json` file.
    pub fn from_env_or_default() -> Option<Self> {
        if let Some(raw) = std::env::var_os("MAILCRAFT_CREDENTIALS_FILE") {
            let trimmed = raw.to_string_lossy();
            let trimmed = trimmed.trim();
            if !trimmed.is_empty() {
                return Some(Self::new(PathBuf::from(trimmed)));
            }
        }
        #[cfg(not(test))]
        if let Some(home) = std::env::var_os("HOME") {
            let candidate = PathBuf::from(home).join(".config/candlefish/mailcraft/credentials.json");
            if std::fs::symlink_metadata(&candidate).is_ok() {
                return Some(Self::new(candidate));
            }
        }
        None
    }

    /// Verify `self.path` is either absent (`Ok(false)`) or a regular, non-symlink, owner-only
    /// file (`Ok(true)`).
    fn check_safe(&self) -> Result<bool, SecretError> {
        let meta = match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(SecretError::Refused),
            Ok(meta) => meta,
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return Err(SecretError::Refused);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if (meta.permissions().mode() & 0o077) != 0 {
                return Err(SecretError::Refused);
            }
        }
        Ok(true)
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, SecretError> {
        if !self.check_safe()? {
            return Ok(BTreeMap::new());
        }
        let bytes = std::fs::read(&self.path).map_err(|_| SecretError::Refused)?;
        if bytes.is_empty() {
            return Ok(BTreeMap::new());
        }
        serde_json::from_slice(&bytes).map_err(|_| SecretError::Refused)
    }

    fn save_map(&self, map: &BTreeMap<String, String>) -> Result<(), SecretError> {
        let _ = self.check_safe()?;
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            mailcraft_engine::store::create_private_dir_all(dir).map_err(|_| SecretError::Refused)?;
        }
        let mut bytes = serde_json::to_vec_pretty(map).map_err(|_| SecretError::Refused)?;
        bytes.push(b'\n');
        mailcraft_engine::store::write_atomic(&self.path, &bytes).map_err(|_| SecretError::Refused)
    }
}

impl SecretStore for FileSecretStore {
    fn get(&self, key: &str) -> Option<String> {
        self.read(key).ok().flatten()
    }

    fn read(&self, key: &str) -> Result<Option<String>, SecretError> {
        let _guard = self.lock.lock().map_err(|_| SecretError::Refused)?;
        let map = self.load_map()?;
        Ok(map.get(key).cloned().filter(|v| !v.is_empty()))
    }

    fn set(&self, key: &str, secret: &str) -> Result<(), SecretError> {
        if secret.is_empty() {
            return self.remove(key);
        }
        if secret.chars().count() > MAX_SECRET_CHARS {
            return Err(SecretError::TooLong);
        }
        let _guard = self.lock.lock().map_err(|_| SecretError::Refused)?;
        let mut map = self.load_map()?;
        map.insert(key.to_string(), secret.to_string());
        self.save_map(&map)
    }

    fn delete(&self, key: &str) {
        let _ = self.remove(key);
    }

    fn remove(&self, key: &str) -> Result<(), SecretError> {
        let _guard = self.lock.lock().map_err(|_| SecretError::Refused)?;
        if !self.check_safe()? {
            return Ok(());
        }
        let mut map = self.load_map()?;
        if map.remove(key).is_some() {
            self.save_map(&map)?;
        }
        Ok(())
    }
}

/// Look up an account's stored secret (`"refresh"` or `"password"`), checking the server-bound key
/// first and the legacy address-only key second.
pub fn lookup_account_secret(store: &dyn SecretStore, kind: &str, account: &mailcraft_model::Account) -> Option<String> {
    store
        .get(&secret_key(kind, account))
        .or_else(|| store.get(&legacy_secret_key(kind, &account.email)))
}
