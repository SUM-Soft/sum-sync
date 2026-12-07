//! Header-authenticated AEAD `ChaCha20-Poly1305` envelope for `transfer_journal.upload_session_url_enc`
//! (`docs/specs/security.md` §9.3).
//!
//! # Wire Layout
//! ```text
//! version (1 byte = 0x01) || key_id (4 bytes u32 BE) || nonce (12 bytes CSPRNG) || ciphertext || poly1305_tag (16 bytes)
//! ```
//!
//! # Associated Data (AAD)
//! ```text
//! "sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id
//! ```
//! where `job_id`, `run_id`, and `op_id` are validated canonical lowercase UUIDs.

use std::collections::BTreeMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::RunnerError;

/// Current binary envelope format version (`0x01`).
pub const ENVELOPE_VERSION_V1: u8 = 0x01;

/// Exact ASCII prefix for the mandatory AAD binding (`docs/specs/security.md` §9.3).
pub const ENVELOPE_AAD_PREFIX: &[u8] = b"sumsync:transfer_journal:upload_session_url:v1:";

/// Byte length of the unencrypted header (`version (1B) || key_id (4B BE)`).
pub const ENVELOPE_HEADER_LEN: usize = 5;

/// Byte length of the CSPRNG ChaCha20-Poly1305 nonce.
pub const ENVELOPE_NONCE_LEN: usize = 12;

/// Byte length of the Poly1305 authentication tag.
pub const ENVELOPE_TAG_LEN: usize = 16;

/// Minimum valid envelope size (`header + nonce + tag`, i.e. 0-byte ciphertext).
pub const ENVELOPE_MIN_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN + ENVELOPE_TAG_LEN;

/// Canonical UUID context bound into the AEAD AAD to prevent cross-job, cross-run, or cross-op
/// ciphertext transplantation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeAadContext<'a> {
    pub job_id: &'a str,
    pub run_id: &'a str,
    pub op_id: &'a str,
}

impl<'a> EnvelopeAadContext<'a> {
    /// Creates a new AAD context referencing `job_id`, `run_id`, and `op_id`.
    pub const fn new(job_id: &'a str, run_id: &'a str, op_id: &'a str) -> Self {
        Self {
            job_id,
            run_id,
            op_id,
        }
    }

    /// Validates that `job_id`, `run_id`, and `op_id` are canonical lowercase hyphenated UUIDs
    /// (preventing AAD delimiter injection) and constructs the exact §9.3 AAD byte sequence.
    pub fn build_aad(&self, version: u8, key_id: u32) -> Result<Vec<u8>, RunnerError> {
        validate_canonical_uuid("job_id", self.job_id)?;
        validate_canonical_uuid("run_id", self.run_id)?;
        validate_canonical_uuid("op_id", self.op_id)?;

        let mut aad = Vec::with_capacity(
            ENVELOPE_AAD_PREFIX.len()
                + ENVELOPE_HEADER_LEN
                + 3
                + self.job_id.len()
                + self.run_id.len()
                + self.op_id.len(),
        );
        aad.extend_from_slice(ENVELOPE_AAD_PREFIX);
        aad.push(version);
        aad.extend_from_slice(&key_id.to_be_bytes());
        aad.push(b':');
        aad.extend_from_slice(self.job_id.as_bytes());
        aad.push(b':');
        aad.extend_from_slice(self.run_id.as_bytes());
        aad.push(b':');
        aad.extend_from_slice(self.op_id.as_bytes());
        Ok(aad)
    }
}

/// Validates that `raw` is a canonical lowercase hyphenated UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn validate_canonical_uuid(field: &str, raw: &str) -> Result<Uuid, RunnerError> {
    let parsed = Uuid::parse_str(raw).map_err(|_| {
        RunnerError::Crypto(format!(
            "{field} must be a valid canonical UUID for AEAD AAD binding"
        ))
    })?;
    if parsed.hyphenated().to_string() != raw {
        return Err(RunnerError::Crypto(format!(
            "{field} must use canonical lowercase hyphenated UUID representation"
        )));
    }
    Ok(parsed)
}

/// Versioned ChaCha20-Poly1305 key ring supporting zero-downtime key rotation for
/// `transfer_journal.upload_session_url_enc`.
///
/// All raw key material is wrapped in [`Zeroizing`] and redacted from [`fmt::Debug`].
pub struct UploadSessionCipher {
    active_key_id: u32,
    keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
}

/// Exported `(active_key_id, [(key_id, 256-bit key)])` ring snapshot for encrypted persistence.
pub(crate) type ExportedKeyring = (u32, Vec<(u32, Zeroizing<[u8; 32]>)>);

impl UploadSessionCipher {
    /// Creates a new cipher ring with a single active key (`key_id`, 256-bit key).
    pub fn new(key_id: u32, key: [u8; 32]) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(key_id, Zeroizing::new(key));
        Self {
            active_key_id: key_id,
            keys,
        }
    }

    /// Generates a fresh 256-bit CSPRNG key under `key_id`.
    pub fn generate(key_id: u32) -> Result<Self, RunnerError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut())
            .map_err(|err| RunnerError::Crypto(format!("CSPRNG key generation failed: {err}")))?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id, key);
        Ok(Self {
            active_key_id: key_id,
            keys,
        })
    }

    /// Reconstructs a key ring from persisted `(key_id, key_bytes)` pairs and an `active_key_id`.
    pub fn from_keyring(
        active_key_id: u32,
        keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    ) -> Result<Self, RunnerError> {
        if !keys.contains_key(&active_key_id) {
            return Err(RunnerError::Crypto(format!(
                "active key_id {active_key_id} is missing from upload session key ring"
            )));
        }
        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Returns the currently active `key_id` used for new encryptions.
    pub const fn active_key_id(&self) -> u32 {
        self.active_key_id
    }

    /// Returns all key IDs currently retained in the ring (active + historical rotation keys).
    pub fn key_ids(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    /// Rotates to a new `key_id` (`active_key_id + 1`) with `new_key`, retaining previous keys
    /// so in-flight `resumable` rows encrypted under older `key_id`s can still be decrypted and
    /// adopted cleanly.
    pub fn rotate(&mut self, new_key: [u8; 32]) -> Result<u32, RunnerError> {
        let next_id = self
            .active_key_id
            .checked_add(1)
            .ok_or_else(|| RunnerError::Crypto("key_id space exhausted".to_owned()))?;
        self.keys.insert(next_id, Zeroizing::new(new_key));
        self.active_key_id = next_id;
        Ok(next_id)
    }

    /// Rotates to a freshly generated CSPRNG 256-bit key (`active_key_id + 1`).
    pub fn rotate_random(&mut self) -> Result<u32, RunnerError> {
        let next_id = self
            .active_key_id
            .checked_add(1)
            .ok_or_else(|| RunnerError::Crypto("key_id space exhausted".to_owned()))?;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut())
            .map_err(|err| RunnerError::Crypto(format!("CSPRNG key rotation failed: {err}")))?;
        self.keys.insert(next_id, key);
        self.active_key_id = next_id;
        Ok(next_id)
    }

    /// Retires an old `key_id` once no `resumable` journal rows reference it.
    /// Refuses to remove the currently active key.
    pub fn retire_key(&mut self, key_id: u32) -> Result<bool, RunnerError> {
        if key_id == self.active_key_id {
            return Err(RunnerError::Crypto(format!(
                "cannot retire currently active key_id {key_id}"
            )));
        }
        Ok(self.keys.remove(&key_id).is_some())
    }

    /// Exports key entries (used exclusively by encrypted vault persistence).
    pub(crate) fn export_keys(&self) -> ExportedKeyring {
        let entries = self.keys.iter().map(|(&id, k)| (id, k.clone())).collect();
        (self.active_key_id, entries)
    }

    /// Encrypts `upload_session_url` into the §9.3 binary envelope using a fresh 12-byte CSPRNG
    /// nonce and AAD binding `(version, key_id, job_id, run_id, op_id)`.
    pub fn encrypt(
        &self,
        upload_session_url: &SecretString,
        ctx: &EnvelopeAadContext<'_>,
    ) -> Result<Vec<u8>, RunnerError> {
        let plaintext = upload_session_url.expose_secret().as_bytes();
        if plaintext.is_empty() {
            return Err(RunnerError::Crypto(
                "upload_session_url must not be empty".to_owned(),
            ));
        }

        let key_bytes = self.keys.get(&self.active_key_id).ok_or_else(|| {
            RunnerError::Crypto(format!("active key_id {} not found", self.active_key_id))
        })?;
        let aad = ctx.build_aad(ENVELOPE_VERSION_V1, self.active_key_id)?;

        let mut nonce_bytes = [0u8; ENVELOPE_NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|err| RunnerError::Crypto(format!("CSPRNG nonce generation failed: {err}")))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_slice()));
        let ciphertext_and_tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| RunnerError::Crypto("ChaCha20-Poly1305 encryption failed".to_owned()))?;

        let mut out =
            Vec::with_capacity(ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN + ciphertext_and_tag.len());
        out.push(ENVELOPE_VERSION_V1);
        out.extend_from_slice(&self.active_key_id.to_be_bytes());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext_and_tag);
        Ok(out)
    }

    /// Decrypts and authenticates a §9.3 binary envelope against `ctx` (`job_id`, `run_id`, `op_id`).
    ///
    /// Fails closed on truncated envelopes, unsupported versions, unknown `key_id`, header
    /// tampering, ciphertext/tag tampering, or mismatched `(job_id, run_id, op_id)` AAD.
    pub fn decrypt(
        &self,
        envelope: &[u8],
        ctx: &EnvelopeAadContext<'_>,
    ) -> Result<SecretString, RunnerError> {
        if envelope.len() < ENVELOPE_MIN_LEN {
            return Err(RunnerError::Crypto(format!(
                "AEAD envelope too short: {} bytes (minimum {ENVELOPE_MIN_LEN})",
                envelope.len()
            )));
        }

        let version = envelope[0];
        if version != ENVELOPE_VERSION_V1 {
            return Err(RunnerError::Crypto(format!(
                "unsupported AEAD envelope version: {version:#04x}"
            )));
        }

        let key_id = u32::from_be_bytes([envelope[1], envelope[2], envelope[3], envelope[4]]);
        let nonce_slice = &envelope[ENVELOPE_HEADER_LEN..ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN];
        let ciphertext_and_tag = &envelope[ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN..];

        let key_bytes = self.keys.get(&key_id).ok_or_else(|| {
            RunnerError::Crypto(format!(
                "unknown AEAD envelope key_id {key_id}; key may have been rotated out"
            ))
        })?;
        let aad = ctx.build_aad(version, key_id)?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_slice()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce_slice),
                    Payload {
                        msg: ciphertext_and_tag,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    RunnerError::Crypto(
                        "AEAD envelope authentication failed (tampered envelope or mismatched AAD)"
                            .to_owned(),
                    )
                })?,
        );

        let url = std::str::from_utf8(&plaintext).map_err(|_| {
            RunnerError::Crypto("decrypted upload_session_url is not valid UTF-8".to_owned())
        })?;
        Ok(SecretString::from(url))
    }

    /// Re-encrypts an existing envelope from `old_ctx` into a brand-new envelope bound to `new_ctx`
    /// with the active `key_id` and a fresh 12-byte CSPRNG nonce (used when adopting a `resumable`
    /// upload session into a new `sync_run`).
    pub fn reencrypt_for_adoption(
        &self,
        old_envelope: &[u8],
        old_ctx: &EnvelopeAadContext<'_>,
        new_ctx: &EnvelopeAadContext<'_>,
    ) -> Result<(SecretString, Vec<u8>), RunnerError> {
        let secret = self.decrypt(old_envelope, old_ctx)?;
        let fresh_envelope = self.encrypt(&secret, new_ctx)?;
        Ok((secret, fresh_envelope))
    }
}

impl fmt::Debug for UploadSessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadSessionCipher")
            .field("active_key_id", &self.active_key_id)
            .field("keys", &self.key_ids())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_uuids() -> (String, String, String) {
        (
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
        )
    }

    #[test]
    fn envelope_roundtrip_layout_and_unique_nonces() {
        let cipher = UploadSessionCipher::new(7, [0x42; 32]);
        let (job_id, run_id, op_id) = sample_uuids();
        let ctx = EnvelopeAadContext::new(&job_id, &run_id, &op_id);
        let url = SecretString::from("https://graph.microsoft.com/upload/session-secret-token");

        let enc1 = cipher.encrypt(&url, &ctx).unwrap();
        let enc2 = cipher.encrypt(&url, &ctx).unwrap();

        // Exact wire layout: version (1B) || key_id (4B BE) || nonce (12B) || ciphertext || tag (16B)
        assert_eq!(enc1[0], ENVELOPE_VERSION_V1);
        assert_eq!(u32::from_be_bytes([enc1[1], enc1[2], enc1[3], enc1[4]]), 7);
        assert_eq!(
            enc1.len(),
            ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN + url.expose_secret().len() + ENVELOPE_TAG_LEN
        );
        // Fresh CSPRNG nonces produce distinct envelopes for identical plaintexts.
        assert_ne!(&enc1[5..17], &enc2[5..17]);
        assert_ne!(enc1, enc2);

        let dec1 = cipher.decrypt(&enc1, &ctx).unwrap();
        let dec2 = cipher.decrypt(&enc2, &ctx).unwrap();
        assert_eq!(dec1.expose_secret(), url.expose_secret());
        assert_eq!(dec2.expose_secret(), url.expose_secret());

        // Debug must redact keys.
        let dbg = format!("{cipher:?}");
        assert!(!dbg.contains("66"));
        assert!(dbg.contains("active_key_id: 7"));
    }

    #[test]
    fn envelope_rejects_header_ciphertext_and_aad_tampering() {
        let mut cipher = UploadSessionCipher::new(1, [0x11; 32]);
        cipher.rotate([0x22; 32]).unwrap(); // key_id = 2

        let (job_id, run_id, op_id) = sample_uuids();
        let ctx = EnvelopeAadContext::new(&job_id, &run_id, &op_id);
        let url = SecretString::from("https://upload.example.com/v1/abc");
        let enc = cipher.encrypt(&url, &ctx).unwrap();

        // 1. Tampering with version byte fails.
        let mut bad_ver = enc.clone();
        bad_ver[0] = 0x02;
        assert!(cipher.decrypt(&bad_ver, &ctx).is_err());

        // 2. Tampering with key_id header fails (even if key_id 1 exists in the ring!).
        let mut bad_kid = enc.clone();
        bad_kid[1..5].copy_from_slice(&1u32.to_be_bytes());
        assert!(cipher.decrypt(&bad_kid, &ctx).is_err());

        // 3. Tampering with nonce, ciphertext, or tag fails.
        for idx in [5usize, 17, enc.len() - 1] {
            let mut tampered = enc.clone();
            tampered[idx] ^= 0x01;
            assert!(
                cipher.decrypt(&tampered, &ctx).is_err(),
                "tampering byte {idx} must fail authentication"
            );
        }

        // 4. Transplanting ciphertext to another job_id, run_id, or op_id fails AAD verification.
        let other_uuid = Uuid::new_v4().to_string();
        assert!(
            cipher
                .decrypt(&enc, &EnvelopeAadContext::new(&other_uuid, &run_id, &op_id))
                .is_err()
        );
        assert!(
            cipher
                .decrypt(&enc, &EnvelopeAadContext::new(&job_id, &other_uuid, &op_id))
                .is_err()
        );
        assert!(
            cipher
                .decrypt(
                    &enc,
                    &EnvelopeAadContext::new(&job_id, &run_id, &other_uuid)
                )
                .is_err()
        );
    }

    #[test]
    fn envelope_rejects_non_canonical_uuid_aad_inputs() {
        let cipher = UploadSessionCipher::new(1, [0x33; 32]);
        let (_, run_id, op_id) = sample_uuids();
        let url = SecretString::from("https://upload.example.com/session");

        // Non-UUID or uppercase UUID or colon-injected string must fail closed.
        for bad in [
            "not-a-uuid",
            "job:with:colon",
            &Uuid::new_v4().to_string().to_uppercase(),
            &Uuid::new_v4().simple().to_string(),
        ] {
            let ctx = EnvelopeAadContext::new(bad, &run_id, &op_id);
            assert!(cipher.encrypt(&url, &ctx).is_err());
        }
    }

    #[test]
    fn key_rotation_and_adoption_reencryption_work_cleanly() {
        let mut cipher = UploadSessionCipher::new(1, [0xAA; 32]);
        let (job_id, old_run_id, old_op_id) = sample_uuids();
        let old_ctx = EnvelopeAadContext::new(&job_id, &old_run_id, &old_op_id);
        let url = SecretString::from("https://upload.example.com/chunked/42");

        let old_enc = cipher.encrypt(&url, &old_ctx).unwrap();
        assert_eq!(
            u32::from_be_bytes([old_enc[1], old_enc[2], old_enc[3], old_enc[4]]),
            1
        );

        // Rotate to key_id = 2; old envelope still decrypts and re-encrypts under key_id = 2.
        let new_kid = cipher.rotate([0xBB; 32]).unwrap();
        assert_eq!(new_kid, 2);

        let new_run_id = Uuid::new_v4().to_string();
        let new_op_id = Uuid::new_v4().to_string();
        let new_ctx = EnvelopeAadContext::new(&job_id, &new_run_id, &new_op_id);

        let (decrypted, new_enc) = cipher
            .reencrypt_for_adoption(&old_enc, &old_ctx, &new_ctx)
            .unwrap();
        assert_eq!(decrypted.expose_secret(), url.expose_secret());
        assert_eq!(
            u32::from_be_bytes([new_enc[1], new_enc[2], new_enc[3], new_enc[4]]),
            2
        );

        // Retire old key_id = 1; new envelope still decrypts, old envelope now fails.
        assert!(cipher.retire_key(1).unwrap());
        assert!(cipher.retire_key(2).is_err()); // cannot retire active key
        assert!(cipher.decrypt(&old_enc, &old_ctx).is_err());
        assert_eq!(
            cipher.decrypt(&new_enc, &new_ctx).unwrap().expose_secret(),
            url.expose_secret()
        );
    }
}
