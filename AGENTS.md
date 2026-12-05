# Segue Core

- Scope: keep edits and git writes inside the active checkout/worktree. Never push to `main` or modify reference clones.
- Safety: never run `sudo`/root commands, touch host PF/routes/DNS, open a `utun`, or commit secrets/live endpoints.
- Toolchain (macOS external disk; `-j 4` max):
  `export CARGO_HOME=/Volumes/dev/ci/cargo RUSTUP_HOME=/Volumes/dev/ci/rustup CARGO_TARGET_DIR=/Volumes/dev/ci/bee-target.noindex PATH=/Volumes/dev/ci/cargo/bin:$PATH`
- Changelog: never edit `CHANGELOG.md`; put a 1-2 line fragment in `docs/changelog.d/<slice>.md` when needed.
- Before finishing, run `python3 scripts/check-repo-hygiene.py` and `python3 scripts/check-core-invariants.py`.
