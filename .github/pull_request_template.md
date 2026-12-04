## Summary
<!-- Concise description of what changed and why. -->

Closes #

## Spec Traceability
- **`docs/SPEC.md` / `docs/specs/*` section(s) implemented:**
- **Spec / architecture updated in this PR?** (Yes / No — if Yes, summarize why)

## Safety & Verification Checklist
- [ ] Implementation matches `docs/SPEC.md` & `docs/specs/*` (or updates the relevant spec file(s) & `docs/ARCHITECTURE.md` in this PR)
- [ ] No safety invariants (`I1–I12`) or OS soundness tests were weakened or skipped
- [ ] Strict crate dependency DAG & zero-I/O purity preserved (`.github/scripts/check-dag.sh`)
- [ ] No secrets logged or stored in plaintext configs/job tables (`secrecy::SecretString` used where applicable)
- [ ] Local CI-parity verification passed (`scripts/verify.ps1` or `scripts/verify.sh`)
