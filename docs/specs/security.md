# SumSync Spec — Security & Secrets Model

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §9)  
> **Scope & Context:** Cross-cutting security contract referenced by [`state.md`](state.md), [`storage.md`](storage.md), [`onedrive.md`](onedrive.md), and [`remote.md`](remote.md)

---

## 9. Security & Secrets Model

1. **Zero Secrets in Config or Job Tables:** `jobs` and TOML configs store only opaque `account_id` references.
2. **Credential Storage & Headless Daemon Unlock:** OS keyring (`keyring` crate) primary; encrypted file vault (Argon2id/keyfile + `ChaCha20-Poly1305`, `0600`) for headless Linux without D-Bus. Unattended `sumsync daemon` unlocks via `systemd` `LoadCredential=` or a `0600` keyfile (interactive runs prompt for the Argon2id passphrase when no OS keyring is available).
3. **Formal AEAD Envelope for `transfer_journal.upload_session_url_enc`:**
   - Algorithm: `ChaCha20-Poly1305` (256-bit key stored in OS keyring / headless vault).
   - Binary envelope layout:
     ```text
     version (1 byte = 0x01) || key_id (4 bytes u32 BE) || nonce (12 bytes CSPRNG, unique per encryption) || ciphertext || poly1305_tag (16 bytes)
     ```
   - **Mandatory Associated Data (AAD):** `"sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id` where `job_id`, `run_id`, and `op_id` are validated canonical UUIDs (including the 5-byte envelope header in AAD authenticates `version` and `key_id` against tampering, while preventing transplanting ciphertext across jobs, runs, or ops; adoption into a new run re-encrypts with a fresh random 12-byte nonce and the new run's AAD!).
   - **Key Rotation:** Increment `key_id`; retain previous key version in keyring/vault only until all `resumable` rows using old `key_id` are superseded/cleared.
   - Always wipe `upload_session_url_enc = NULL` on terminal status (`done`, `reconciled`, `superseded`, `failed`, `aborted`).
4. **Filesystem Permissions:** State DB (`state.db`, `-wal`, `-shm`), lock files, config dir, and audit logs created owner-only (`0700` dirs / `0600` files on Unix in `v0.1`; owner-only Windows DACL hardening in `v0.2` so `sumsync-state` remains `#![forbid(unsafe_code)]` with zero Win32 FFI in `v0.1`).
5. **In-Memory & Log Redaction:** Wrap all tokens, passwords, and session URLs in `secrecy::SecretString`; never log auth headers, tokens, or session URLs.
6. **Path Traversal Defense:** `RelPath` forbids `..`, leading `/`, NUL; `LocalEndpoint` enforces canonical root containment.
