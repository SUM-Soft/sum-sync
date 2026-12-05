//! Shared credential store abstraction (`SecretStore`).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;
use secrecy::SecretString;

use crate::error::StorageError;

/// Shared credential store abstraction (implemented once in `sumsync-storage` for OS keyring
/// and headless Argon2id/keyfile vault) used by `sumsync-onedrive`, `sumsync-remote`, and
/// `sumsync-runner`.
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// Retrieves a secret by opaque `key`, or `Ok(None)` if not present.
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError>;

    /// Stores or replaces a secret under opaque `key`.
    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError>;

    /// Deletes any secret stored under opaque `key` (idempotent if absent).
    async fn delete_secret(&self, key: &str) -> Result<(), StorageError>;
}

/// In-memory [`SecretStore`] implementation for tests and chaos simulations.
///
/// Redacts all stored values in its [`fmt::Debug`] implementation.
#[derive(Default)]
pub struct MemorySecretStore {
    secrets: Mutex<HashMap<String, SecretString>>,
}

impl MemorySecretStore {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .secrets
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("MemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

#[async_trait]
impl SecretStore for MemorySecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        let guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        Ok(guard.get(key).cloned())
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        guard.insert(key.to_owned(), value);
        Ok(())
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        let mut guard = self
            .secrets
            .lock()
            .map_err(|_| StorageError::Permanent("memory secret store lock poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }
}
