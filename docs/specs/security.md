# SumSync Spec — Security & Secrets Model

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §9)  
> **Scope & Context:** Cross-cutting security contract referenced by [`state.md`](state.md), [`storage.md`](storage.md), [`onedrive.md`](onedrive.md), and [`remote.md`](remote.md)

---

## 9. Security & Secrets Model

1. **Zero Secrets in Config or Job Tables:** `jobs` and TOML configs store only opaque `account_id` references.
2. **Credential Storage & Headless Daemon Unlock:**
   - **Headless Daemon Unlock (`v0.2`, `sumsync-runner` `DaemonUnlockSource` + `EncryptedFileSecretStore`):**
     - Implements `sumsync_storage::SecretStore` backed by an encrypted local vault file (`ChaCha20-Poly1305`, `0600`) for headless Linux servers without D-Bus and unattended daemon runs.
     - **Unlock Sources & Defaults:**
       - `systemd` `LoadCredential=`: `$CREDENTIALS_DIRECTORY/<name>`, defaulting to credential name **`sumsync-vault-key`** (`<name>` must be a single path segment; empty names, `.`, `..`, `/`, `\`, and NUL are rejected).
       - Explicit `0600` keyfile: **`$SUMSYNC_KEYFILE`** environment variable or an explicit filesystem path.
       - **`Auto` resolution order:** checks `$CREDENTIALS_DIRECTORY/<name>` first whenever `$CREDENTIALS_DIRECTORY` is non-empty and the credential path exists; falls back to `$SUMSYNC_KEYFILE` only if `$CREDENTIALS_DIRECTORY` is unset/empty or the credential path does not exist (never silently falling back across symlink, permission, or I/O errors).
     - **Keyfile & Vault Safety Constraints:**
       - Refuse symlinks and reparse points atomically (`O_NOFOLLOW | O_NONBLOCK` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` + reparse-point check on Windows) and reject non-regular files (directories, FIFOs, sockets, device nodes).
       - On Unix, inspect permissions via `fstat` on the already-opened file descriptor (zero `stat`-to-`open` TOCTOU window) and require owner-only permissions `(mode & !0o600) == 0` (accepting `0600` user keyfiles/vaults and `0400` read-only `systemd` `LoadCredential=` files; rejecting any group, world, execute, or setuid/setgid/sticky bits).
       - Keyfiles are read verbatim (no whitespace trimming, preserving raw binary key entropy), bounded to **minimum 32 bytes** (256 bits) and **maximum 4,096 bytes** (4 KiB). The 256-bit vault encryption key is derived via domain-separated `blake3::derive_key("sumsync vault master key v1", raw_key_bytes)`.
       - Encrypted vault files are bounded to **maximum 4 MiB** (`4,194,304` bytes).
       - Vault mutations perform atomic temp-write in the vault's parent directory (`0700` on Unix, exclusive `0600` temp file with `O_NOFOLLOW`) -> `flush` + `sync_all` -> close -> atomic `rename` -> best-effort parent directory `sync_all` on Unix.
     - **Encrypted Vault Wire Format:**
       ```text
       magic (8 bytes = "SSVAULT1") || version (1 byte = 0x01) || nonce (12 bytes CSPRNG, unique per write) || ciphertext || poly1305_tag (16 bytes)
       ```
       - Algorithm: `ChaCha20-Poly1305` (256-bit derived master key).
       - **Mandatory Associated Data (AAD):** the 9-byte versioned header `magic || version` (`"SSVAULT1" || 0x01`), authenticating both magic and format version against tampering.
       - Stores encrypted `SecretStore` key-value entries, including persistent `UploadSessionCipher` keyring serialization under key `sumsync:upload_session_keyring:v1`.
   - **Deferred to `v0.3`:** OS keyring (`keyring` crate) primary backend wiring, interactive Argon2id passphrase prompting/unlock when no OS keyring is available, and `sumsync auth` / `sumsync daemon` CLI subcommands (wired when `sumsync-onedrive` introduces live OAuth tokens and resumable upload sessions).
3. **Formal AEAD Envelope for `transfer_journal.upload_session_url_enc`:**
   - Algorithm: `ChaCha20-Poly1305` (256-bit key stored in OS keyring / headless vault).
   - Binary envelope layout:
     ```text
     version (1 byte = 0x01) || key_id (4 bytes u32 BE) || nonce (12 bytes CSPRNG, unique per encryption) || ciphertext || poly1305_tag (16 bytes)
     ```
   - **Mandatory Associated Data (AAD):** `"sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id` where `job_id`, `run_id`, and `op_id` are validated canonical lowercase hyphenated UUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) to prevent delimiter injection (including the 5-byte envelope header in AAD authenticates `version` and `key_id` against tampering, while preventing transplanting ciphertext across jobs, runs, or ops; adoption into a new run re-encrypts with a fresh random 12-byte nonce and the new run's AAD!).
   - **Key Rotation:** Increment `key_id`; retain previous key version in keyring/vault only until all `resumable` rows using old `key_id` are superseded/cleared.
   - Always wipe `upload_session_url_enc = NULL` on terminal status (`done`, `reconciled`, `superseded`, `failed`, `aborted`).
4. **Filesystem Permissions:** State DB (`state.db`, `-wal`, `-shm`), lock files, config dir, and audit logs created owner-only (`0700` dirs / `0600` files on Unix in `v0.1`; owner-only Windows DACL hardening in `v0.2` so `sumsync-state` remains `#![forbid(unsafe_code)]` with zero Win32 FFI in `v0.1`).
5. **In-Memory & Log Redaction:** Wrap all tokens, passwords, and session URLs in `secrecy::SecretString` and zeroize raw key/plaintext buffers via `zeroize::Zeroizing`; never log auth headers, tokens, keys, or session URLs.
6. **Path Traversal Defense:** `RelPath` forbids `..`, leading `/`, NUL; `LocalEndpoint` enforces canonical root containment.
