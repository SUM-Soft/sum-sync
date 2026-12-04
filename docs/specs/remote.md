# SumSync Spec — NAS & Cloud Backends (`sumsync-remote`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (`SPEC.md` v0.3.3, Step 8 / `v0.5`)  
> **Scope & Context:** Depends on `sumsync-model` and `sumsync-storage` (NEVER `sumsync-state`); see [`storage.md`](storage.md), [`runner.md`](runner.md), and [`security.md`](security.md)

---

## Status

Planned for **`v0.5` (Step 8)** — detailed protocol contracts for `SMB2/3`, `SFTP`, `S3`, and `WebDAV` will be authored here before implementation begins.

## Baseline Constraints (Already Normative)

1. **100% Pure Rust Dependencies ([`../SPEC.md` §1, §2.2](../SPEC.md#22-strict-dependency-dag-enforced-by-code-review--ci)):**
   - Pure-Rust clients only (`smb2`/`smb`, `russh`/`russh-sftp`, `opendal`, `secrecy`) — no external C/Go system libraries (`libsmbclient`, `libssh2`, OpenSSL).
   - MUST NOT depend on `sumsync-state`; credentials use the shared `SecretStore` trait in [`storage.md`](storage.md) and rules in [`security.md`](security.md).
2. **Case Folding & Probing ([`storage.md`](storage.md)):**
   - Server-dependent remote endpoints (`SMB NAS`, `SFTP`, `WebDAV`) default conservatively to `CaseFoldingMode::UnicodeFull`, with `probe_root` dynamically probing case sensitivity when writable and falling back conservatively to `UnicodeFull` if unavailable.
3. **Atomicity & Non-Atomic Overwrite Guards ([`runner.md` §8.1](runner.md#81-backend-atomicity-matrix)):**
   - **S3:** `PutObject` / Multipart `CompleteMultipartUpload` (`supports_atomic_rename = true`); abort incomplete multipart uploads on failure.
   - **SMB2/3:** `.sumsync.tmp.<job8>.<op_id>` -> `FileRenameInformation(ReplaceIfExists)` (`supports_atomic_rename = true`); fall back to versioning-before-overwrite if server rejects atomic replace.
   - **SFTP / WebDAV:** Dynamically probe atomic replace (`posix-rename@openssh.com` / `PUT` temp + `MOVE Overwrite: T`); when unsupported, set `supports_atomic_rename = false` so the planner enforces versioning or explicit `allow_non_atomic_overwrite` + Case C crash recovery.
