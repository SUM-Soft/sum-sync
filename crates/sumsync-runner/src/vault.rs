//! Headless daemon unlock (`systemd` `LoadCredential=` / `0600` keyfile) and encrypted local
//! [`SecretStore`] vault (`docs/specs/security.md` §9.2).
//!
//! # Wire Format
//!
//! ```text
//! magic (8B = "SSVAULT1") || version (1B = 0x01) || nonce (12B CSPRNG) || ciphertext || poly1305_tag (16B)
//! ```
//!
//! The 9-byte versioned header (`magic || version`) is bound as mandatory AEAD Associated Data
//! (`ChaCha20-Poly1305`) so any tampering with the header, nonce, ciphertext, or tag fails
//! authentication.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sumsync_storage::{SecretStore, StorageError};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{CryptoError, UPLOAD_SESSION_KEYRING_SECRET_KEY, UploadSessionCipher};

/// Default `systemd` `LoadCredential=` filename inside `$CREDENTIALS_DIRECTORY`.
pub const DEFAULT_SYSTEMD_CREDENTIAL_NAME: &str = "sumsync-vault-key";

/// Standard `systemd` environment variable pointing to the per-service credentials directory.
pub const SYSTEMD_CREDENTIALS_DIR_ENV: &str = "CREDENTIALS_DIRECTORY";

/// Environment variable pointing to an explicit `0600` keyfile for headless daemon unlock.
pub const KEYFILE_ENV: &str = "SUMSYNC_KEYFILE";

/// Minimum accepted raw keyfile length in bytes (256 bits).
pub const MIN_KEYFILE_BYTES: usize = 32;

/// Maximum accepted keyfile length in bytes (4 KiB) to guard against unbounded reads.
pub const MAX_KEYFILE_BYTES: u64 = 4_096;

/// Maximum accepted encrypted vault file size in bytes (4 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// 8-byte ASCII magic header identifying a SumSync encrypted local secret vault.
pub const VAULT_MAGIC: [u8; 8] = *b"SSVAULT1";

/// Current encrypted vault wire format version byte (`0x01`).
pub const VAULT_FORMAT_VERSION: u8 = 0x01;

/// Authenticated header length in bytes: `VAULT_MAGIC (8B) || version (1B)`.
pub const VAULT_HEADER_LEN: usize = VAULT_MAGIC.len() + 1;

/// ChaCha20-Poly1305 nonce length in bytes (96-bit CSPRNG nonce).
pub const VAULT_NONCE_LEN: usize = 12;

/// Poly1305 authentication tag length in bytes (128-bit tag).
pub const VAULT_TAG_LEN: usize = 16;

/// Minimum valid encrypted vault file length in bytes: header (9B) + nonce (12B) + tag (16B).
pub const VAULT_MIN_FILE_LEN: usize = VAULT_HEADER_LEN + VAULT_NONCE_LEN + VAULT_TAG_LEN;

const VAULT_MASTER_KEY_CONTEXT: &str = "sumsync vault master key v1";
const VAULT_KEY_LEN: usize = 32;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Typed errors returned by [`DaemonUnlockSource`] and [`EncryptedFileSecretStore`].
///
/// Error messages never include key material, plaintext secrets, or decrypted vault payloads.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Neither `$CREDENTIALS_DIRECTORY/<name>` nor `$SUMSYNC_KEYFILE` was configured.
    #[error(
        "no headless vault unlock source configured (expected $CREDENTIALS_DIRECTORY/<name> or $SUMSYNC_KEYFILE)"
    )]
    NoUnlockSourceConfigured,

    /// An explicitly requested environment variable was unset or empty.
    #[error("required environment variable '{var}' is unset or empty")]
    MissingEnvVar {
        /// Missing environment variable name.
        var: &'static str,
    },

    /// `systemd` `LoadCredential=` name was empty or contained path traversal characters.
    #[error("invalid systemd credential name '{0}' (must be a single filename segment)")]
    InvalidCredentialName(String),

    /// Supplied keyfile or vault path was empty or had no filename component.
    #[error("invalid vault or keyfile path: {reason}")]
    InvalidPath {
        /// Static explanation of why the path is invalid.
        reason: &'static str,
    },

    /// Refused to follow a symlink or reparse point (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`).
    #[error("refusing to open symlink or reparse point at '{path}'")]
    SymlinkRefused {
        /// Path that resolved to a symlink or reparse point.
        path: PathBuf,
    },

    /// Target path was a directory, FIFO, socket, or device rather than a regular file.
    #[error("path '{path}' is not a regular file")]
    NotRegularFile {
        /// Non-regular filesystem path.
        path: PathBuf,
    },

    /// Unix file mode violated owner-only `0600` maximum permissions (`(mode & !0o600) != 0`).
    #[error("insecure permissions 0{mode:04o} on '{path}' (must be owner-only, e.g. 0600 or 0400)")]
    InsecurePermissions {
        /// Path with overly permissive mode bits.
        path: PathBuf,
        /// Observed Unix permission bits (`mode & 0o7777`).
        mode: u32,
    },

    /// Windows security descriptor / DACL permitted unauthorized access on a keyfile or vault.
    #[error(
        "insecure Windows DACL on '{path}': {reason} (must restrict access to the owner, SYSTEM, or BUILTIN\\Administrators)"
    )]
    InsecureWindowsDacl {
        /// Path with an insecure or unsupported Windows DACL.
        path: PathBuf,
        /// Non-secret diagnostic explanation (e.g. unauthorized SID string or NULL DACL).
        reason: String,
    },

    /// Keyfile contained fewer bytes than [`MIN_KEYFILE_BYTES`].
    #[error("keyfile '{path}' is too short: {actual} bytes (minimum {minimum})")]
    KeyMaterialTooShort {
        /// Path to the undersized keyfile.
        path: PathBuf,
        /// Observed byte length.
        actual: usize,
        /// Required minimum byte length.
        minimum: usize,
    },

    /// Keyfile or vault file exceeded its defensive maximum byte limit.
    #[error("file '{path}' exceeds maximum allowed size: {actual} bytes (maximum {maximum})")]
    FileTooLarge {
        /// Path to the oversized file.
        path: PathBuf,
        /// Observed byte size (or bounded lower bound when growing concurrently).
        actual: u64,
        /// Enforced maximum byte limit.
        maximum: u64,
    },

    /// Vault file was truncated or did not begin with [`VAULT_MAGIC`] (`SSVAULT1`).
    #[error("invalid encrypted vault header")]
    InvalidVaultHeader,

    /// Vault file declared an unsupported format version byte.
    #[error("unsupported encrypted vault version 0x{found:02x} (expected 0x{expected:02x})")]
    UnsupportedVaultVersion {
        /// Version byte found in the vault header or payload.
        found: u8,
        /// Supported vault version byte.
        expected: u8,
    },

    /// Vault AEAD decryption failed (wrong key or tampered file) or decrypted JSON was corrupt.
    #[error("encrypted vault authentication or payload validation failed")]
    VaultCorrupted,

    /// Keyring serialization or upload-session cryptographic error.
    #[error("upload session crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Operating system CSPRNG failed.
    #[error("OS CSPRNG failure: {0}")]
    RngFailed(String),

    /// Underlying filesystem I/O error.
    #[error("vault I/O error at '{path}': {source}")]
    Io {
        /// Path associated with the I/O failure.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Internal store lock was poisoned by a panic in another thread.
    #[error("encrypted secret store lock poisoned")]
    LockPoisoned,
}

impl From<VaultError> for StorageError {
    fn from(err: VaultError) -> Self {
        match &err {
            VaultError::InsecurePermissions { .. } | VaultError::InsecureWindowsDacl { .. } => {
                StorageError::PermissionDenied(err.to_string())
            }
            VaultError::Io { source, .. } => match source.kind() {
                ErrorKind::PermissionDenied => StorageError::PermissionDenied(err.to_string()),
                ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                    StorageError::Transient(err.to_string())
                }
                _ => StorageError::Permanent(err.to_string()),
            },
            _ => StorageError::Permanent(err.to_string()),
        }
    }
}

/// Which unlock mechanism [`DaemonUnlockSource::resolve_path`] selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockSourceKind {
    /// `systemd` `LoadCredential=` file inside `$CREDENTIALS_DIRECTORY`.
    SystemdCredential,
    /// Explicit or `$SUMSYNC_KEYFILE`-configured `0600` keyfile.
    Keyfile,
}

/// Concrete unlock key path resolved by [`DaemonUnlockSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUnlockKey {
    /// Selected unlock mechanism.
    pub kind: UnlockSourceKind,
    /// Filesystem path to the keyfile or `systemd` credential file.
    pub path: PathBuf,
}

/// Derived 256-bit ChaCha20-Poly1305 vault master key stored in a [`Zeroizing`] buffer.
///
/// Redacts all key bytes in [`fmt::Debug`].
pub struct VaultMasterKey(Zeroizing<[u8; VAULT_KEY_LEN]>);

impl fmt::Debug for VaultMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultMasterKey(<redacted>)")
    }
}

impl VaultMasterKey {
    /// Derives a 256-bit vault master key from raw key material using domain-separated
    /// `blake3::derive_key("sumsync vault master key v1", raw_bytes)`.
    ///
    /// Enforces [`MIN_KEYFILE_BYTES`] (`32`) <= `raw_bytes.len()` <= [`MAX_KEYFILE_BYTES`]
    /// (`4096`) on verbatim bytes (no whitespace trimming).
    pub fn derive_from_key_material(raw_bytes: &[u8]) -> Result<Self, VaultError> {
        Self::derive_for_path(Path::new("<memory>"), raw_bytes)
    }

    /// Constructs a [`VaultMasterKey`] directly from a 32-byte key buffer.
    pub fn from_raw_master_key(key: Zeroizing<[u8; VAULT_KEY_LEN]>) -> Self {
        Self(key)
    }

    fn derive_for_path(path: &Path, raw_bytes: &[u8]) -> Result<Self, VaultError> {
        if raw_bytes.len() < MIN_KEYFILE_BYTES {
            return Err(VaultError::KeyMaterialTooShort {
                path: path.to_path_buf(),
                actual: raw_bytes.len(),
                minimum: MIN_KEYFILE_BYTES,
            });
        }
        let len_u64 = u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX);
        if len_u64 > MAX_KEYFILE_BYTES {
            return Err(VaultError::FileTooLarge {
                path: path.to_path_buf(),
                actual: len_u64,
                maximum: MAX_KEYFILE_BYTES,
            });
        }
        let derived = blake3::derive_key(VAULT_MASTER_KEY_CONTEXT, raw_bytes);
        Ok(Self(Zeroizing::new(derived)))
    }
}

/// Headless daemon unlock source (`docs/specs/security.md` §9.2).
///
/// Supports `systemd` `LoadCredential=` (`$CREDENTIALS_DIRECTORY/<name>`, defaulting to
/// `sumsync-vault-key`), explicit or `$SUMSYNC_KEYFILE` `0600` keyfiles, and `Auto` resolution
/// (`LoadCredential=` first, then `$SUMSYNC_KEYFILE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonUnlockSource {
    /// `systemd` `LoadCredential=` at `$CREDENTIALS_DIRECTORY/<credential_name>`.
    SystemdCredential {
        /// Single-segment credential filename inside `$CREDENTIALS_DIRECTORY`.
        credential_name: String,
    },
    /// Explicit `0600` keyfile path (does not read environment variables).
    Keyfile(PathBuf),
    /// Keyfile path read from `$SUMSYNC_KEYFILE`.
    EnvKeyfile,
    /// Auto-resolve `$CREDENTIALS_DIRECTORY/<credential_name>` first, then `$SUMSYNC_KEYFILE`.
    Auto {
        /// Single-segment credential filename inside `$CREDENTIALS_DIRECTORY`.
        credential_name: String,
    },
}

impl Default for DaemonUnlockSource {
    fn default() -> Self {
        Self::auto()
    }
}

impl DaemonUnlockSource {
    /// Creates an [`Self::Auto`] source using [`DEFAULT_SYSTEMD_CREDENTIAL_NAME`].
    pub fn auto() -> Self {
        Self::Auto {
            credential_name: DEFAULT_SYSTEMD_CREDENTIAL_NAME.to_owned(),
        }
    }

    /// Creates an [`Self::Auto`] source using a custom `systemd` credential filename.
    pub fn auto_with_credential(credential_name: impl Into<String>) -> Self {
        Self::Auto {
            credential_name: credential_name.into(),
        }
    }

    /// Creates a [`Self::SystemdCredential`] source using [`DEFAULT_SYSTEMD_CREDENTIAL_NAME`].
    pub fn systemd_default() -> Self {
        Self::SystemdCredential {
            credential_name: DEFAULT_SYSTEMD_CREDENTIAL_NAME.to_owned(),
        }
    }

    /// Creates a [`Self::SystemdCredential`] source with a custom credential filename.
    pub fn systemd_credential(credential_name: impl Into<String>) -> Self {
        Self::SystemdCredential {
            credential_name: credential_name.into(),
        }
    }

    /// Creates an explicit [`Self::Keyfile`] unlock source.
    pub fn keyfile(path: impl Into<PathBuf>) -> Self {
        Self::Keyfile(path.into())
    }

    /// Creates a [`Self::EnvKeyfile`] source backed by `$SUMSYNC_KEYFILE`.
    pub fn env_keyfile() -> Self {
        Self::EnvKeyfile
    }

    /// Resolves this source to a concrete unlock key path using the process environment.
    pub fn resolve_path(&self) -> Result<ResolvedUnlockKey, VaultError> {
        self.resolve_path_with_env(|key| std::env::var_os(key))
    }

    /// Resolves this source using a caller-supplied environment lookup function.
    ///
    /// Useful for deterministic, parallel-safe testing without mutating process environment
    /// variables.
    pub fn resolve_path_with_env<F>(
        &self,
        mut env_lookup: F,
    ) -> Result<ResolvedUnlockKey, VaultError>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        match self {
            Self::SystemdCredential { credential_name } => {
                validate_credential_name(credential_name)?;
                let creds_dir = env_lookup(SYSTEMD_CREDENTIALS_DIR_ENV)
                    .filter(|v| !v.is_empty())
                    .ok_or(VaultError::MissingEnvVar {
                        var: SYSTEMD_CREDENTIALS_DIR_ENV,
                    })?;
                Ok(ResolvedUnlockKey {
                    kind: UnlockSourceKind::SystemdCredential,
                    path: PathBuf::from(creds_dir).join(credential_name),
                })
            }
            Self::Keyfile(path) => {
                validate_file_path(path)?;
                Ok(ResolvedUnlockKey {
                    kind: UnlockSourceKind::Keyfile,
                    path: path.clone(),
                })
            }
            Self::EnvKeyfile => {
                let raw = env_lookup(KEYFILE_ENV)
                    .filter(|v| !v.is_empty())
                    .ok_or(VaultError::MissingEnvVar { var: KEYFILE_ENV })?;
                let path = PathBuf::from(raw);
                validate_file_path(&path)?;
                Ok(ResolvedUnlockKey {
                    kind: UnlockSourceKind::Keyfile,
                    path,
                })
            }
            Self::Auto { credential_name } => {
                validate_credential_name(credential_name)?;
                if let Some(creds_dir) =
                    env_lookup(SYSTEMD_CREDENTIALS_DIR_ENV).filter(|v| !v.is_empty())
                {
                    let candidate = PathBuf::from(creds_dir).join(credential_name);
                    match fs::symlink_metadata(&candidate) {
                        Ok(_) => {
                            return Ok(ResolvedUnlockKey {
                                kind: UnlockSourceKind::SystemdCredential,
                                path: candidate,
                            });
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            // Credential file absent inside $CREDENTIALS_DIRECTORY; fall back to
                            // $SUMSYNC_KEYFILE when present.
                        }
                        Err(source) => {
                            return Err(VaultError::Io {
                                path: candidate,
                                source,
                            });
                        }
                    }
                }
                if let Some(raw_keyfile) = env_lookup(KEYFILE_ENV).filter(|v| !v.is_empty()) {
                    let path = PathBuf::from(raw_keyfile);
                    validate_file_path(&path)?;
                    return Ok(ResolvedUnlockKey {
                        kind: UnlockSourceKind::Keyfile,
                        path,
                    });
                }
                Err(VaultError::NoUnlockSourceConfigured)
            }
        }
    }

    /// Resolves and defensively reads the keyfile using the process environment, deriving the
    /// 256-bit [`VaultMasterKey`].
    pub fn load_master_key(&self) -> Result<VaultMasterKey, VaultError> {
        self.load_master_key_with_env(|key| std::env::var_os(key))
    }

    /// Resolves and defensively reads the keyfile using a custom environment lookup function,
    /// deriving the 256-bit [`VaultMasterKey`].
    pub fn load_master_key_with_env<F>(&self, env_lookup: F) -> Result<VaultMasterKey, VaultError>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let resolved = self.resolve_path_with_env(env_lookup)?;
        let raw_key = read_secure_file(&resolved.path, MAX_KEYFILE_BYTES)?;
        VaultMasterKey::derive_for_path(&resolved.path, &raw_key)
    }
}

/// Encrypted local [`SecretStore`] backed by a single `ChaCha20-Poly1305` vault file with
/// versioned header authentication (`SSVAULT1 || 0x01` bound in AAD), `0600` owner-only file
/// enforcement on Unix, symlink refusal, and atomic temp-write + `sync_all` + rename updates
/// (`docs/specs/security.md` §9.2).
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    master_key: VaultMasterKey,
    entries: Mutex<BTreeMap<String, SecretString>>,
}

impl fmt::Debug for EncryptedFileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .entries
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("EncryptedFileSecretStore")
            .field("path", &self.path)
            .field("entry_count", &count)
            .field("master_key", &self.master_key)
            .finish()
    }
}

impl EncryptedFileSecretStore {
    /// Opens (or prepares to create on first write) an encrypted vault at `vault_path`,
    /// unlocking via `unlock_source` and the process environment.
    pub fn open(
        vault_path: impl Into<PathBuf>,
        unlock_source: &DaemonUnlockSource,
    ) -> Result<Self, VaultError> {
        let master_key = unlock_source.load_master_key()?;
        Self::open_with_master_key(vault_path, master_key)
    }

    /// Opens an encrypted vault at `vault_path`, unlocking via `unlock_source` and a custom
    /// environment lookup function.
    pub fn open_with_env<F>(
        vault_path: impl Into<PathBuf>,
        unlock_source: &DaemonUnlockSource,
        env_lookup: F,
    ) -> Result<Self, VaultError>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let master_key = unlock_source.load_master_key_with_env(env_lookup)?;
        Self::open_with_master_key(vault_path, master_key)
    }

    /// Opens an encrypted vault at `vault_path` using an already-derived [`VaultMasterKey`].
    ///
    /// If `vault_path` already exists on disk, defensively validates symlink/regular-file/Unix
    /// `0600` constraints, checks the bounded size, authenticates the `SSVAULT1 || 0x01` header
    /// and ciphertext, and loads all stored entries. If `vault_path` does not yet exist, starts
    /// with an empty store and creates the file atomically on the first mutating write.
    pub fn open_with_master_key(
        vault_path: impl Into<PathBuf>,
        master_key: VaultMasterKey,
    ) -> Result<Self, VaultError> {
        let path = vault_path.into();
        validate_file_path(&path)?;

        let entries = match read_secure_file(&path, MAX_VAULT_FILE_BYTES) {
            Ok(raw_vault) => decrypt_vault_entries(&raw_vault, &master_key)?,
            Err(VaultError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                BTreeMap::new()
            }
            Err(err) => return Err(err),
        };

        Ok(Self {
            path,
            master_key,
            entries: Mutex::new(entries),
        })
    }

    /// Returns the filesystem path of the encrypted vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronously retrieves a secret by opaque `key`, or `Ok(None)` if absent.
    pub fn get_secret_sync(&self, key: &str) -> Result<Option<SecretString>, VaultError> {
        let guard = self.entries.lock().map_err(|_| VaultError::LockPoisoned)?;
        Ok(guard.get(key).cloned())
    }

    /// Synchronously stores or replaces a secret under opaque `key` and atomically persists the
    /// encrypted vault file with a fresh 12-byte CSPRNG nonce.
    ///
    /// In-memory state is updated only after the atomic disk commit succeeds.
    pub fn set_secret_sync(&self, key: &str, value: SecretString) -> Result<(), VaultError> {
        let mut guard = self.entries.lock().map_err(|_| VaultError::LockPoisoned)?;
        let previous = guard.insert(key.to_owned(), value);
        let persist_res = self.persist_entries(&guard);
        if let Err(err) = persist_res {
            match previous {
                Some(old) => {
                    guard.insert(key.to_owned(), old);
                }
                None => {
                    guard.remove(key);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Synchronously deletes a secret under opaque `key` (idempotent if absent) and atomically
    /// persists the updated encrypted vault file when a removal occurred.
    pub fn delete_secret_sync(&self, key: &str) -> Result<(), VaultError> {
        let mut guard = self.entries.lock().map_err(|_| VaultError::LockPoisoned)?;
        let Some(previous) = guard.remove(key) else {
            return Ok(());
        };
        if let Err(err) = self.persist_entries(&guard) {
            guard.insert(key.to_owned(), previous);
            return Err(err);
        }
        Ok(())
    }

    /// Loads the persisted [`UploadSessionCipher`] keyring from this vault under
    /// [`UPLOAD_SESSION_KEYRING_SECRET_KEY`], returning `Ok(None)` if not yet initialized.
    pub fn load_upload_session_cipher(&self) -> Result<Option<UploadSessionCipher>, VaultError> {
        let Some(secret) = self.get_secret_sync(UPLOAD_SESSION_KEYRING_SECRET_KEY)? else {
            return Ok(None);
        };
        let cipher = UploadSessionCipher::from_secret_string(&secret)?;
        Ok(Some(cipher))
    }

    /// Serializes and atomically persists `cipher`'s keyring into this vault under
    /// [`UPLOAD_SESSION_KEYRING_SECRET_KEY`].
    pub fn save_upload_session_cipher(
        &self,
        cipher: &UploadSessionCipher,
    ) -> Result<(), VaultError> {
        let secret = cipher.to_secret_string()?;
        self.set_secret_sync(UPLOAD_SESSION_KEYRING_SECRET_KEY, secret)
    }

    /// Atomically loads the persisted [`UploadSessionCipher`] keyring from this vault, or
    /// generates and persists a fresh `key_id = 1` keyring when absent.
    pub fn load_or_create_upload_session_cipher(&self) -> Result<UploadSessionCipher, VaultError> {
        let mut guard = self.entries.lock().map_err(|_| VaultError::LockPoisoned)?;
        if let Some(secret) = guard.get(UPLOAD_SESSION_KEYRING_SECRET_KEY) {
            return UploadSessionCipher::from_secret_string(secret).map_err(VaultError::from);
        }
        let fresh = UploadSessionCipher::generate()?;
        let secret = fresh.to_secret_string()?;
        guard.insert(UPLOAD_SESSION_KEYRING_SECRET_KEY.to_owned(), secret);
        if let Err(err) = self.persist_entries(&guard) {
            guard.remove(UPLOAD_SESSION_KEYRING_SECRET_KEY);
            return Err(err);
        }
        Ok(fresh)
    }

    fn persist_entries(&self, entries: &BTreeMap<String, SecretString>) -> Result<(), VaultError> {
        let encrypted = encrypt_vault_entries(&self.path, entries, &self.master_key)?;
        write_vault_atomic(&self.path, &encrypted)
    }
}

#[async_trait]
impl SecretStore for EncryptedFileSecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        self.get_secret_sync(key).map_err(StorageError::from)
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        self.set_secret_sync(key, value).map_err(StorageError::from)
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        self.delete_secret_sync(key).map_err(StorageError::from)
    }
}

#[derive(Serialize, Deserialize)]
struct VaultPayload {
    version: u8,
    entries: BTreeMap<String, String>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for value in self.entries.values_mut() {
            value.zeroize();
        }
    }
}

fn build_vault_header() -> [u8; VAULT_HEADER_LEN] {
    let mut header = [0u8; VAULT_HEADER_LEN];
    header[..VAULT_MAGIC.len()].copy_from_slice(&VAULT_MAGIC);
    header[VAULT_MAGIC.len()] = VAULT_FORMAT_VERSION;
    header
}

fn encrypt_vault_entries(
    vault_path: &Path,
    entries: &BTreeMap<String, SecretString>,
    master_key: &VaultMasterKey,
) -> Result<Vec<u8>, VaultError> {
    let mut plain_entries = BTreeMap::new();
    for (k, v) in entries {
        plain_entries.insert(k.clone(), v.expose_secret().to_owned());
    }
    let payload = VaultPayload {
        version: VAULT_FORMAT_VERSION,
        entries: plain_entries,
    };
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| VaultError::VaultCorrupted)?);
    drop(payload);

    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|err| VaultError::RngFailed(err.to_string()))?;

    let header = build_vault_header();
    let cipher = ChaCha20Poly1305::new(&Key::from(*master_key.0));
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| VaultError::VaultCorrupted)?;
    drop(plaintext);

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + VAULT_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    let total_len = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if total_len > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::FileTooLarge {
            path: vault_path.to_path_buf(),
            actual: total_len,
            maximum: MAX_VAULT_FILE_BYTES,
        });
    }
    Ok(out)
}

fn decrypt_vault_entries(
    raw: &[u8],
    master_key: &VaultMasterKey,
) -> Result<BTreeMap<String, SecretString>, VaultError> {
    if raw.len() < VAULT_MIN_FILE_LEN || raw[..VAULT_MAGIC.len()] != VAULT_MAGIC {
        return Err(VaultError::InvalidVaultHeader);
    }
    let version = raw[VAULT_MAGIC.len()];
    if version != VAULT_FORMAT_VERSION {
        return Err(VaultError::UnsupportedVaultVersion {
            found: version,
            expected: VAULT_FORMAT_VERSION,
        });
    }

    let header = &raw[..VAULT_HEADER_LEN];
    let nonce_bytes: [u8; VAULT_NONCE_LEN] = raw
        [VAULT_HEADER_LEN..VAULT_HEADER_LEN + VAULT_NONCE_LEN]
        .try_into()
        .map_err(|_| VaultError::InvalidVaultHeader)?;
    let ciphertext_and_tag = &raw[VAULT_HEADER_LEN + VAULT_NONCE_LEN..];

    let cipher = ChaCha20Poly1305::new(&Key::from(*master_key.0));
    let nonce = Nonce::from(nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext_and_tag,
                    aad: header,
                },
            )
            .map_err(|_| VaultError::VaultCorrupted)?,
    );

    let mut payload: VaultPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::VaultCorrupted)?;
    drop(plaintext);

    if payload.version != VAULT_FORMAT_VERSION {
        return Err(VaultError::UnsupportedVaultVersion {
            found: payload.version,
            expected: VAULT_FORMAT_VERSION,
        });
    }

    let mut out = BTreeMap::new();
    for (k, v) in std::mem::take(&mut payload.entries) {
        out.insert(k, SecretString::from(v));
    }
    Ok(out)
}

fn validate_credential_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(VaultError::InvalidCredentialName(name.to_owned()));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(VaultError::InvalidCredentialName(name.to_owned())),
    }
}

fn validate_file_path(path: &Path) -> Result<(), VaultError> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::InvalidPath {
            reason: "path must not be empty",
        });
    }
    if path.file_name().is_none() {
        return Err(VaultError::InvalidPath {
            reason: "path must name a file",
        });
    }
    Ok(())
}

/// Defensively opens `path` without following symlinks, inspects `fstat` metadata on the open
/// file descriptor (regular file, Unix `0600`-subset owner-only permissions, bounded size), and
/// reads its exact bytes into a [`Zeroizing`] buffer.
fn read_secure_file(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let file = open_secure_readonly(path)?;
    let meta = file.metadata().map_err(|source| VaultError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(VaultError::SymlinkRefused {
                path: path.to_path_buf(),
            });
        }
    }

    if !meta.is_file() {
        return Err(VaultError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }

    check_owner_only_file_permissions(path, &file, &meta)?;

    if meta.len() > max_bytes {
        return Err(VaultError::FileTooLarge {
            path: path.to_path_buf(),
            actual: meta.len(),
            maximum: max_bytes,
        });
    }

    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| VaultError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > max_bytes {
        return Err(VaultError::FileTooLarge {
            path: path.to_path_buf(),
            actual: read_len,
            maximum: max_bytes,
        });
    }

    Ok(buf)
}

fn open_secure_readonly(path: &Path) -> Result<File, VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| {
                if source.raw_os_error() == Some(libc::ELOOP) {
                    VaultError::SymlinkRefused {
                        path: path.to_path_buf(),
                    }
                } else {
                    VaultError::Io {
                        path: path.to_path_buf(),
                        source,
                    }
                }
            })
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => Ok(file),
            Err(source) => {
                // On Windows, opening a directory or directory symlink/junction without
                // FILE_FLAG_BACKUP_SEMANTICS fails with PermissionDenied; classify precisely.
                if let Ok(meta) = fs::symlink_metadata(path) {
                    if meta.file_type().is_symlink()
                        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    {
                        return Err(VaultError::SymlinkRefused {
                            path: path.to_path_buf(),
                        });
                    }
                    if !meta.is_file() {
                        return Err(VaultError::NotRegularFile {
                            path: path.to_path_buf(),
                        });
                    }
                }
                Err(VaultError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(path).map_err(|source| VaultError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::SymlinkRefused {
                path: path.to_path_buf(),
            });
        }
        File::open(path).map_err(|source| VaultError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}

#[cfg(unix)]
fn check_unix_owner_only_mode(path: &Path, meta: &fs::Metadata) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    // Owner-only read/write maximum (0600): permits 0600 and 0400 (systemd LoadCredential=),
    // rejecting any group/other/execute/setuid/setgid/sticky bits.
    if (mode & !0o600) != 0 {
        return Err(VaultError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg_attr(not(any(unix, windows)), allow(clippy::unnecessary_wraps))]
fn check_owner_only_file_permissions(
    path: &Path,
    file: &File,
    meta: &fs::Metadata,
) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        let _ = file;
        check_unix_owner_only_mode(path, meta)
    }

    #[cfg(windows)]
    {
        let _ = meta;
        match sumsync_state::permissions::verify_owner_only_file_dacl(file) {
            Ok(()) => Ok(()),
            Err(sumsync_state::permissions::WindowsDaclError::Insecure { reason }) => {
                Err(VaultError::InsecureWindowsDacl {
                    path: path.to_path_buf(),
                    reason,
                })
            }
            Err(sumsync_state::permissions::WindowsDaclError::Io(source)) => Err(VaultError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, file, meta);
        Ok(())
    }
}

fn check_existing_vault_target(path: &Path) -> Result<(), VaultError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let file = match open_secure_readonly(path) {
            Ok(f) => f,
            Err(VaultError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let meta = file.metadata().map_err(|source| VaultError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(VaultError::SymlinkRefused {
                path: path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(VaultError::NotRegularFile {
                path: path.to_path_buf(),
            });
        }
        check_owner_only_file_permissions(path, &file, &meta)?;
        // Handle drops here before caller performs atomic rename.
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(VaultError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };

        if meta.file_type().is_symlink() {
            return Err(VaultError::SymlinkRefused {
                path: path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(VaultError::NotRegularFile {
                path: path.to_path_buf(),
            });
        }
        #[cfg(unix)]
        check_unix_owner_only_mode(path, &meta)?;
        Ok(())
    }
}

fn ensure_owner_only_parent_dir(file_path: &Path) -> Result<PathBuf, VaultError> {
    let parent = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    sumsync_state::permissions::ensure_owner_only_dir(parent).map_err(|source| VaultError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    Ok(parent.to_path_buf())
}

fn write_vault_atomic(vault_path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    check_existing_vault_target(vault_path)?;
    let parent = ensure_owner_only_parent_dir(vault_path)?;
    let tmp_path = parent.join(format!(".sumsync-vault.{}.tmp", Uuid::new_v4()));

    #[cfg(windows)]
    let mut file = sumsync_state::permissions::create_new_owner_only_file_handle(&tmp_path)
        .map_err(|source| VaultError::Io {
            path: tmp_path.clone(),
            source,
        })?;

    #[cfg(not(windows))]
    let mut file = {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(&tmp_path).map_err(|source| VaultError::Io {
            path: tmp_path.clone(),
            source,
        })?
    };

    let write_res = (|| -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| VaultError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
        }
        file.write_all(bytes).map_err(|source| VaultError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.flush().map_err(|source| VaultError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| VaultError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        Ok(())
    })();

    // Always close the file handle before renaming (required on Windows) or unlinking.
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = check_existing_vault_target(vault_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp_path, vault_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io {
            path: vault_path.to_path_buf(),
            source,
        });
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(&parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_name_rejects_traversal_and_separators() {
        assert!(validate_credential_name(DEFAULT_SYSTEMD_CREDENTIAL_NAME).is_ok());
        for bad in ["", ".", "..", "../secret", "a/b", "a\\b", "key\0null"] {
            assert!(
                matches!(
                    validate_credential_name(bad),
                    Err(VaultError::InvalidCredentialName(_))
                ),
                "must reject invalid credential name {bad:?}"
            );
        }
    }

    #[test]
    fn vault_header_is_authenticated_in_aad() {
        let key = VaultMasterKey::derive_from_key_material(&[0x55; 32]).unwrap();
        let mut entries = BTreeMap::new();
        entries.insert("acct".to_owned(), SecretString::from("super-secret"));
        let encrypted = encrypt_vault_entries(Path::new("vault.bin"), &entries, &key).unwrap();

        assert_eq!(&encrypted[..8], &VAULT_MAGIC);
        assert_eq!(encrypted[8], VAULT_FORMAT_VERSION);

        // Encrypt with a mismatched AAD but place the valid header on the wire: decrypt must fail.
        let cipher = ChaCha20Poly1305::new(&Key::from(*key.0));
        let nonce = Nonce::from([0x11; VAULT_NONCE_LEN]);
        let forged_ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: br#"{"version":1,"entries":{}}"#.as_slice(),
                    aad: b"WRONG_AAD",
                },
            )
            .unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(&build_vault_header());
        forged.extend_from_slice(&[0x11; VAULT_NONCE_LEN]);
        forged.extend_from_slice(&forged_ct);

        assert!(matches!(
            decrypt_vault_entries(&forged, &key),
            Err(VaultError::VaultCorrupted)
        ));
    }

    #[test]
    fn vault_master_key_debug_is_redacted() {
        let key = VaultMasterKey::derive_from_key_material(&[0xAB; 32]).unwrap();
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "VaultMasterKey(<redacted>)");
    }
}
