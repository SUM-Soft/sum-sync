# SumSync Spec — CLI Surface (`sumsync-cli`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §11)  
> **Scope & Context:** Headless CLI & daemon frontend; see [`../SPEC.md`](../SPEC.md) & [`runner.md`](runner.md)

---

## 11. CLI Surface (`sumsync-cli`)

```bash
# Create a local sync job (Mirror requires explicit --confirm-mirror-destructive in scripts)
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" --exclude "**/.git/**" \
  --versioning trash:30d

# Dry-run diff preview (default safe workflow; supports --json)
sumsync plan "Home-Backup"
sumsync plan "Home-Backup" --json

# Execute planned sync (--force-delete-override is interactive-only and forbidden with --non-interactive)
sumsync sync "Home-Backup"

# Inspect audit trail, conflicts, and version snapshots (v0.2+)
sumsync audit <run-id> --json
sumsync conflicts list "Home-Backup"
sumsync versions list "Home-Backup"

# Authenticate Microsoft account (v0.3+: PKCE or --device-code)
sumsync auth login onedrive --name home
sumsync auth login onedrive --name work --tenant <tenant-id> --client-id <optional-byo-id>

# Daemon mode (runs scheduled & real-time jobs; systemd-ready)
sumsync daemon --config ~/.config/sumsync/config.toml
```
