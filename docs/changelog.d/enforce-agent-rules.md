CI & repo tooling:
- Replace local developer path in `lab/e2e/run.sh` with `${SEGUE_E2E_SERVER_CONFIG:-./server.json}` and remove stale local path from `AGENTS.md`.
- Add `scripts/check-repo-hygiene.py` and `scripts/check-core-invariants.py` (enforcing edition 2021 / MSRV 1.96, `segue-kernel` `carrier-minimal`, zero `xray-*` crate deps, vendor patch ledgers, `AGENTS.md` size <= 2 KiB, and valid doc references) and wire both into `.github/workflows/quick-check.yml`.
- Prune 0/9 unopened non-CI/non-legal documentation per blinded ablation evaluation (keeping minimal `AGENTS.md`, CI-referenced docs, legal files, and vendor patch ledgers).
