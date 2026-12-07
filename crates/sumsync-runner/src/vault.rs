//! Headless daemon unlock (`systemd` `LoadCredential=` / `0600` keyfile) and encrypted local
//! file [`SecretStore`] (`ChaCha20-Poly1305`, `0600` permissions) (`docs/specs/security.md` §9.2).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sumsync_storage::{SecretStore, StorageError};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{ENVELOPE_NONCE_LEN, UploadSessionCipher};
use crate::error::RunnerError;

/// Default systemd `LoadCredential=` name read from `$CREDENTIALS_DIRECTORY/<name>`.
pub const DEFAULT_SYSTEMD_CREDENTIAL_NAME: &str = "sumsync-vault-key";

/// Environment variable pointing to an explicit `0600` headless keyfile.
pub const ENV_KEYFILE_PATH: &str = "SUMSYNC_KEYFILE";

/// Environment variable set by `systemd` when `LoadCredential=` is configured.
pub const ENV_SYSTEMD_CREDENTIALS_DIR: &str = "CREDENTIALS_DIRECTORY";

/// Secret key under which the serialized upload-session AEAD key ring is stored inside a [`SecretStore`].
pub const UPLOAD_KEYRING_SECRET_KEY: &str = "sumsync:upload_session_keyring:v1";

const VAULT_MAGIC: &[u8; 8] = b"SSVAULT1";
const VAULT_VERSION: u8 = 0x01;
const VAULT_HEADER_LEN: usize = 9; // 8-byte magic + 1-byte version
const VAULT_MIN_LEN: usize = VAULT_HEADER_LEN + ENVELOPE_NONCE_LEN + 16;
const MIN_KEYFILE_BYTES: usize = 32;
const MAX_KEYFILE_BYTES: u64 = 64 * 1024;
const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;

/// Source of the 256-bit master key for headless daemon / CLI vault unlock (`docs/specs/security.md` §9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonUnlockSource {
    /// Reads `$CREDENTIALS_DIRECTORY/<credential_name>` provisioned by `systemd` `LoadCredential=`.
    SystemdCredential {
        /// Optional explicit credentials directory override (defaults to `$CREDENTIALS_DIRECTORY`).
        credentials_dir: Option<PathBuf>,
        /// Credential filename inside `$CREDENTIALS_DIRECTORY` (defaults to [`DEFAULT_SYSTEMD_CREDENTIAL_NAME`]).
        credential_name: String,
    },
    /// Reads an explicit owner-only (`0600` on Unix) keyfile from disk.
    Keyfile(PathBuf),
    /// Automatic headless unlock resolution: tries `systemd` `$CREDENTIALS_DIRECTORY/<credential_name>`
    /// first, then falls back to `$SUMSYNC_KEYFILE`.
    Auto { credential_name: String },
}

impl Default for DaemonUnlockSource {
    fn default() -> Self {
        Self::Auto {
            credential_name: DEFAULT_SYSTEMD_CREDENTIAL_NAME.to_owned(),
        }
    }
}

impl DaemonUnlockSource {
    /// Creates a `systemd` `LoadCredential=` unlock source using the default credential name.
    pub fn systemd_default() -> Self {
        Self::SystemdCredential {
            credentials_dir: None,
            credential_name: DEFAULT_SYSTEMD_CREDENTIAL_NAME.to_owned(),
        }
    }

    /// Creates a `systemd` `LoadCredential=` unlock source from an explicit directory (e.g. tests).
    pub fn systemd_in_dir(dir: impl Into<PathBuf>, credential_name: impl Into<String>) -> Self {
        Self::SystemdCredential {
            credentials_dir: Some(dir.into()),
            credential_name: credential_name.into(),
        }
    }

    /// Creates a standalone `0600` keyfile unlock source.
    pub fn keyfile(path: impl Into<PathBuf>) -> Self {
        Self::Keyfile(path.into())
    }
}

/// Loads and validates a 256-bit headless master key from a `systemd` `LoadCredential=` file or
/// an owner-only `0600` keyfile (`docs/specs/security.md` §9.2).
///
/// Keyfile parsing accepts:
/// - Raw 32-byte binary key
/// - 64 ASCII hex characters (with optional surrounding whitespace/newline)
/// - Arbitrary high-entropy key material >= 32 bytes (domain-separated BLAKE3 KDF to 32 bytes)
///
/// Files smaller than 32 bytes or with insecure non-owner permissions on Unix are rejected.
pub fn load_headless_master_key(
    source: &DaemonUnlockSource,
) -> Result<Zeroizing<[u8; 32]>, RunnerError> {
    match source {
        DaemonUnlockSource::SystemdCredential {
            credentials_dir,
            credential_name,
        } => {
            validate_credential_name(credential_name)?;
            let dir = match credentials_dir {
                Some(d) => d.clone(),
                None => std::env::var_os(ENV_SYSTEMD_CREDENTIALS_DIR)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .ok_or_else(|| {
                        RunnerError::VaultUnlock(format!(
                            "systemd {ENV_SYSTEMD_CREDENTIALS_DIR} environment variable is not set"
                        ))
                    })?,
            };
            let path = dir.join(credential_name);
            read_key_file(&path, true)
        }
        DaemonUnlockSource::Keyfile(path) => read_key_file(path, false),
        DaemonUnlockSource::Auto { credential_name } => {
            validate_credential_name(credential_name)?;
            if let Some(dir) =
                std::env::var_os(ENV_SYSTEMD_CREDENTIALS_DIR).filter(|v| !v.is_empty())
            {
                let cred_path = PathBuf::from(dir).join(credential_name);
                if fs::symlink_metadata(&cred_path).is_ok() {
                    return read_key_file(&cred_path, true);
                }
            }
            if let Some(keyfile) = std::env::var_os(ENV_KEYFILE_PATH).filter(|v| !v.is_empty()) {
                return read_key_file(&PathBuf::from(keyfile), false);
            }
            Err(RunnerError::VaultUnlock(format!(
                "no headless unlock source found: configure systemd LoadCredential={credential_name} ({ENV_SYSTEMD_CREDENTIALS_DIR}) or set {ENV_KEYFILE_PATH} to a 0600 keyfile"
            )))
        }
    }
}

fn validate_credential_name(name: &str) -> Result<(), RunnerError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(RunnerError::VaultUnlock(format!(
            "invalid systemd credential name '{name}'"
        )));
    }
    Ok(())
}

fn open_bounded_owner_only_file(
    path: &Path,
    forbidden_unix_mask: u32,
    max_bytes: u64,
    label: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, RunnerError> {
    #[cfg(not(unix))]
    {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(source) if source.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(RunnerError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        #[cfg(windows)]
        let is_reparse = {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        };
        #[cfg(not(windows))]
        let is_reparse = false;
        if meta.file_type().is_symlink() || is_reparse {
            return Err(RunnerError::VaultUnlock(format!(
                "refusing to read symlinked {label} at {}",
                path.display()
            )));
        }
        let _ = forbidden_unix_mask;
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(source) => {
            #[cfg(unix)]
            if source.raw_os_error() == Some(libc::ELOOP) {
                return Err(RunnerError::VaultUnlock(format!(
                    "refusing to read symlinked {label} at {}",
                    path.display()
                )));
            }
            if source.kind() == ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(RunnerError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    // Inspect metadata via fstat on the open descriptor (eliminating stat->open TOCTOU).
    let meta = file.metadata().map_err(|source| RunnerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(RunnerError::VaultUnlock(format!(
            "{label} path {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(RunnerError::VaultUnlock(format!(
            "{label} at {} exceeds maximum allowed size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & forbidden_unix_mask) != 0 {
            return Err(RunnerError::InsecureKeyfilePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }

    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|source| RunnerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(RunnerError::VaultUnlock(format!(
            "{label} at {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(Some(buf))
}

fn read_key_file(
    path: &Path,
    is_systemd_credential: bool,
) -> Result<Zeroizing<[u8; 32]>, RunnerError> {
    // Standalone keyfiles MUST be strictly owner-only (0600 or 0400 -> no group/other bits).
    // systemd LoadCredential= files live on a private credfs mount (0400 or 0440 for service
    // group); world-accessible bits (0o007) are always forbidden.
    let forbidden_mask = if is_systemd_credential { 0o007 } else { 0o077 };
    let raw = open_bounded_owner_only_file(path, forbidden_mask, MAX_KEYFILE_BYTES, "keyfile")?
        .ok_or_else(|| {
            RunnerError::VaultUnlock(format!("keyfile not found at {}", path.display()))
        })?;
    parse_key_material(&raw)
}

fn parse_key_material(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, RunnerError> {
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(raw);
        return Ok(out);
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = Zeroizing::new([0u8; 32]);
            decode_hex_32(trimmed, &mut out)?;
            return Ok(out);
        }
    }

    if raw.len() < MIN_KEYFILE_BYTES {
        return Err(RunnerError::VaultUnlock(format!(
            "keyfile must contain at least {MIN_KEYFILE_BYTES} bytes (or 64 hex chars), got {} bytes",
            raw.len()
        )));
    }

    let derived = blake3::derive_key("sumsync:headless-vault-master-key:v1", raw);
    Ok(Zeroizing::new(derived))
}

fn decode_hex_32(hex: &str, out: &mut [u8; 32]) -> Result<(), RunnerError> {
    let bytes = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Result<u8, RunnerError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RunnerError::VaultUnlock(
            "invalid hex character in keyfile".to_owned(),
        )),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encrypted local file [`SecretStore`] backed by `ChaCha20-Poly1305` and atomic `0600` writes
/// for headless Linux daemons and CLI runs (`docs/specs/security.md` §9.2).
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
    io_lock: Mutex<()>,
}

impl EncryptedFileSecretStore {
    /// Opens (or initializes on first write) an encrypted file vault unlocked by `master_key`.
    ///
    /// If the vault file already exists on disk, verifies its integrity/master key immediately.
    pub fn open(
        path: impl Into<PathBuf>,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, RunnerError> {
        let path = path.into();
        let store = Self {
            path,
            master_key,
            io_lock: Mutex::new(()),
        };
        if fs::symlink_metadata(&store.path).is_ok() {
            let _ = store
                .read_map_locked()
                .map_err(|err| RunnerError::VaultUnlock(err.to_string()))?;
        }
        Ok(store)
    }

    /// Opens an encrypted file vault using a [`DaemonUnlockSource`] (`systemd` `LoadCredential=`
    /// or `0600` keyfile).
    pub fn open_headless(
        vault_path: impl Into<PathBuf>,
        source: &DaemonUnlockSource,
    ) -> Result<Self, RunnerError> {
        let master_key = load_headless_master_key(source)?;
        Self::open(vault_path, master_key)
    }

    /// Returns the filesystem path of the encrypted vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_map_locked(&self) -> Result<BTreeMap<String, Zeroizing<String>>, StorageError> {
        let Some(bytes) =
            open_bounded_owner_only_file(&self.path, 0o077, MAX_VAULT_BYTES, "encrypted vault")
                .map_err(|err| StorageError::Permanent(err.to_string()))?
        else {
            return Ok(BTreeMap::new());
        };

        if bytes.len() < VAULT_MIN_LEN {
            return Err(StorageError::Permanent(format!(
                "encrypted vault '{}' is truncated ({} bytes)",
                self.path.display(),
                bytes.len()
            )));
        }
        if &bytes[0..8] != VAULT_MAGIC || bytes[8] != VAULT_VERSION {
            return Err(StorageError::Permanent(format!(
                "encrypted vault '{}' has invalid header or unsupported version",
                self.path.display()
            )));
        }

        let header = &bytes[0..VAULT_HEADER_LEN];
        let nonce = &bytes[VAULT_HEADER_LEN..VAULT_HEADER_LEN + ENVELOPE_NONCE_LEN];
        let ct = &bytes[VAULT_HEADER_LEN + ENVELOPE_NONCE_LEN..];

        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.master_key.as_slice()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: ct,
                        aad: header,
                    },
                )
                .map_err(|_| {
                    StorageError::Permanent(
                        "failed to decrypt vault (wrong master key or tampered vault file)"
                            .to_owned(),
                    )
                })?,
        );

        let raw_map: BTreeMap<String, String> =
            serde_json::from_slice(&plaintext).map_err(|err| {
                StorageError::Permanent(format!("corrupt decrypted vault payload: {err}"))
            })?;
        Ok(raw_map
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect())
    }

    #[allow(clippy::too_many_lines)]
    fn write_map_locked(
        &self,
        map: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if !parent.exists() {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|err| {
                            StorageError::Permanent(format!(
                                "failed creating vault directory '{}': {err}",
                                parent.display()
                            ))
                        })?;
                }
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(parent).map_err(|err| {
                    StorageError::Permanent(format!(
                        "failed creating vault directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }

        let serializable: BTreeMap<&str, &str> =
            map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let plaintext = Zeroizing::new(serde_json::to_vec(&serializable).map_err(|err| {
            StorageError::Permanent(format!("failed serializing vault map: {err}"))
        })?);

        let mut header = [0u8; VAULT_HEADER_LEN];
        header[0..8].copy_from_slice(VAULT_MAGIC);
        header[8] = VAULT_VERSION;

        let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|err| {
            StorageError::Permanent(format!("vault CSPRNG nonce generation failed: {err}"))
        })?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.master_key.as_slice()));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| {
                StorageError::Permanent("vault ChaCha20-Poly1305 encryption failed".to_owned())
            })?;

        let mut blob = Vec::with_capacity(VAULT_HEADER_LEN + ENVELOPE_NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&header);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        let tmp_name = format!(
            ".{}.tmp.{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vault"),
            Uuid::new_v4()
        );
        let tmp_path = self.path.with_file_name(tmp_name);

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path).map_err(|err| {
            StorageError::Permanent(format!(
                "failed creating vault temp file '{}': {err}",
                tmp_path.display()
            ))
        })?;

        if let Err(err) = file
            .write_all(&blob)
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Permanent(format!(
                "failed writing vault temp file '{}': {err}",
                tmp_path.display()
            )));
        }
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        fs::rename(&tmp_path, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            StorageError::Permanent(format!(
                "failed committing encrypted vault '{}': {err}",
                self.path.display()
            ))
        })?;

        #[cfg(unix)]
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        Ok(())
    }
}

impl fmt::Debug for EncryptedFileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileSecretStore")
            .field("path", &self.path)
            .field("master_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SecretStore for EncryptedFileSecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| StorageError::Permanent("vault lock poisoned".to_owned()))?;
        let map = self.read_map_locked()?;
        Ok(map.get(key).map(|v| SecretString::from(v.as_str())))
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| StorageError::Permanent("vault lock poisoned".to_owned()))?;
        let mut map = self.read_map_locked()?;
        map.insert(
            key.to_owned(),
            Zeroizing::new(value.expose_secret().to_owned()),
        );
        self.write_map_locked(&map)
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| StorageError::Permanent("vault lock poisoned".to_owned()))?;
        let mut map = self.read_map_locked()?;
        if map.remove(key).is_some() {
            self.write_map_locked(&map)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedUploadKeyring {
    active_key_id: u32,
    keys: BTreeMap<u32, String>,
}

impl Drop for PersistedUploadKeyring {
    fn drop(&mut self) {
        for hex in self.keys.values_mut() {
            hex.zeroize();
        }
    }
}

/// Loads the upload-session [`UploadSessionCipher`] key ring from `store`, generating and
/// persisting an initial key (`key_id = 1`) on first use.
pub async fn load_or_create_upload_cipher(
    store: &dyn SecretStore,
) -> Result<UploadSessionCipher, RunnerError> {
    if let Some(secret) = store.get_secret(UPLOAD_KEYRING_SECRET_KEY).await? {
        return deserialize_upload_cipher(secret.expose_secret());
    }
    let cipher = UploadSessionCipher::generate(1)?;
    save_upload_cipher(store, &cipher).await?;
    Ok(cipher)
}

/// Persists `cipher`'s versioned key ring into `store`.
pub async fn save_upload_cipher(
    store: &dyn SecretStore,
    cipher: &UploadSessionCipher,
) -> Result<(), RunnerError> {
    let (active_key_id, raw_keys) = cipher.export_keys();
    let mut hex_keys = BTreeMap::new();
    for (id, key) in raw_keys {
        hex_keys.insert(id, encode_hex(key.as_slice()));
    }
    let payload = PersistedUploadKeyring {
        active_key_id,
        keys: hex_keys,
    };
    let json = Zeroizing::new(serde_json::to_string(&payload)?);
    store
        .set_secret(UPLOAD_KEYRING_SECRET_KEY, SecretString::from(json.as_str()))
        .await?;
    Ok(())
}

fn deserialize_upload_cipher(json: &str) -> Result<UploadSessionCipher, RunnerError> {
    let persisted: PersistedUploadKeyring = serde_json::from_str(json)?;
    let mut keys = BTreeMap::new();
    for (&id, hex_key) in &persisted.keys {
        if hex_key.len() != 64 {
            return Err(RunnerError::Crypto(format!(
                "persisted upload key_id {id} has invalid length"
            )));
        }
        let mut buf = Zeroizing::new([0u8; 32]);
        decode_hex_32(hex_key, &mut buf)?;
        keys.insert(id, buf);
    }
    UploadSessionCipher::from_keyring(persisted.active_key_id, keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::EnvelopeAadContext;

    #[test]
    fn loads_systemd_credential_and_keyfile_formats() {
        let dir = std::env::temp_dir().join(format!("sumsync-vault-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. Raw 32-byte key in systemd CREDENTIALS_DIRECTORY
        let cred_path = dir.join(DEFAULT_SYSTEMD_CREDENTIAL_NAME);
        fs::write(&cred_path, [0x5Au8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let key1 = load_headless_master_key(&DaemonUnlockSource::systemd_in_dir(
            &dir,
            DEFAULT_SYSTEMD_CREDENTIAL_NAME,
        ))
        .unwrap();
        assert_eq!(*key1, [0x5Au8; 32]);

        // 2. 64-char hex keyfile with trailing newline
        let hex_path = dir.join("hex.key");
        let hex_body = format!("{}\n", encode_hex(&[0xABu8; 32]));
        fs::write(&hex_path, hex_body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hex_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let key2 = load_headless_master_key(&DaemonUnlockSource::keyfile(&hex_path)).unwrap();
        assert_eq!(*key2, [0xABu8; 32]);

        // 3. Short keyfile (< 32 bytes) is rejected
        let short_path = dir.join("short.key");
        fs::write(&short_path, b"too-short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&short_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            load_headless_master_key(&DaemonUnlockSource::keyfile(&short_path)),
            Err(RunnerError::VaultUnlock(_))
        ));

        // 4. Oversized keyfile (> 64 KiB) is rejected
        let big_path = dir.join("oversized.key");
        fs::write(
            &big_path,
            vec![0x41u8; usize::try_from(MAX_KEYFILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&big_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            load_headless_master_key(&DaemonUnlockSource::keyfile(&big_path)),
            Err(RunnerError::VaultUnlock(_))
        ));

        // 5. Unix permission enforcement: 0644 keyfile MUST fail with InsecureKeyfilePermissions
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hex_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                load_headless_master_key(&DaemonUnlockSource::keyfile(&hex_path)),
                Err(RunnerError::InsecureKeyfilePermissions { mode: 0o644, .. })
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn encrypted_file_vault_roundtrip_wrong_key_rejection_and_cipher_persistence() {
        let dir = std::env::temp_dir().join(format!("sumsync-enc-vault-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let keyfile = dir.join("daemon.key");
        fs::write(&keyfile, [0x77u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keyfile, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let vault_path = dir.join("vault.enc");
        let vault = EncryptedFileSecretStore::open_headless(
            &vault_path,
            &DaemonUnlockSource::keyfile(&keyfile),
        )
        .unwrap();

        let cipher1 = load_or_create_upload_cipher(&vault).await.unwrap();
        let (job_id, run_id, op_id) = (
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
        );
        let ctx = EnvelopeAadContext::new(&job_id, &run_id, &op_id);
        let secret = SecretString::from("https://graph.microsoft.com/upload/xyz");
        let enc = cipher1.encrypt(&secret, &ctx).unwrap();

        // Vault file on disk MUST NOT contain plaintext secrets.
        let disk_bytes = fs::read(&vault_path).unwrap();
        assert!(!disk_bytes.windows(8).any(|w| w == b"upload_s"));
        assert!(!disk_bytes.windows(8).any(|w| w == b"active_k"));

        // Re-opening with same keyfile recovers identical upload cipher.
        let vault2 = EncryptedFileSecretStore::open_headless(
            &vault_path,
            &DaemonUnlockSource::keyfile(&keyfile),
        )
        .unwrap();
        let cipher2 = load_or_create_upload_cipher(&vault2).await.unwrap();
        assert_eq!(
            cipher2.decrypt(&enc, &ctx).unwrap().expose_secret(),
            secret.expose_secret()
        );

        // Re-opening with wrong master key fails closed.
        assert!(matches!(
            EncryptedFileSecretStore::open(&vault_path, Zeroizing::new([0x99u8; 32])),
            Err(RunnerError::VaultUnlock(_))
        ));

        // Unix vault file permission check: widening vault.enc to 0644 fails closed on open.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                EncryptedFileSecretStore::open(&vault_path, Zeroizing::new([0x77u8; 32])),
                Err(RunnerError::VaultUnlock(_))
            ));
        }

        // Path literally containing "not found" MUST NOT bypass non-regular/oversized vault checks (B5).
        let tricky_dir = dir.join("not found");
        fs::create_dir_all(&tricky_dir).unwrap();
        let dir_as_vault = tricky_dir.join("vault.enc");
        fs::create_dir_all(&dir_as_vault).unwrap();
        assert!(matches!(
            EncryptedFileSecretStore::open(&dir_as_vault, Zeroizing::new([0x77u8; 32])),
            Err(RunnerError::VaultUnlock(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
