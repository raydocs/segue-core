# Segue Core

## Repository write scope
- Write access covers `raydocs/segue-core` and `raydocs/segue-app` (and their worktrees): source edits, commits, branch pushes, pull requests, issues, and workflow dispatches.
- Reading other repositories is allowed when relevant to the task. Writing to any repository outside the two above requires explicit user instruction.
- Verify the target repository (explicit path or `--repo`) before any write operation. Never push directly to `main`.

## Repo rules and validation
- Public clean-room repo (MPL-2.0): never commit secrets, live keys/endpoints, or real user data (synthetic RFC 5737/3849 and `.example` only). Keep `Cargo.lock` committed.
- For daily native Rust work use `scripts/dev.sh {check|build|test} [package]` from the root (default `segue-cli`). It selects pinned Subrosa only for the paths in `CONTRIBUTING.md`. Keep Cargo manifests authoritative; do not run `sr import` or `sr fix`.
- Check the exit status and distinguish reused passes from executed tests. For a Cargo fallback run `cargo <command> --locked -p <package>` directly and report any Subrosa failure separately.
- Keep releases, cross builds, FFI and security checks on Cargo. Required Rust validation (`rust-toolchain.toml` pins `1.96.0`; Go `1.27.4` for oracle scripts under `scripts/`; see `CONTRIBUTING.md`):
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings -W clippy::perf -W clippy::suspicious`
  - `cargo test --workspace --exclude segue-fuzz --all-targets --locked` (never run `--all-targets` on `segue-fuzz`, which launches libFuzzer mains)
- Windows cross-lint (same as CI `rust-checks`): `cargo xwin clippy --target x86_64-pc-windows-msvc --locked -p segue-wintun --all-targets -- -D warnings -W clippy::perf -W clippy::suspicious` and `-p segue-kernel -p segue-transport --lib --bins`. On Windows hosts, `segue-kernel` test targets do not build (`segue-bench` uses Unix `getrusage`); build with `cargo build --release -p segue-kernel -p segue-relay` and keep `wintun.dll` 0.14.1 next to `segue-kernel.exe`.
- Configuration changes must regenerate `docs/config-contract.json` (`cargo run --locked -p segue-config --example config_contract`).
- Shared contracts with `raydocs/segue-app`: `crates/segue-kernel/data/ai-lock.txt`, `GET /v1/status` (`tun_luid`), and the WinTun adapter GUID; coordinate changes across both repos.
- Any edit to `.github/workflows/ci.yml` must pass `bash scripts/tests/check-prerelease-workflow.test.sh`, `bash scripts/tests/check-scheduled-interop-workflow.test.sh`, and `python3 -m unittest scripts.tests.test_candidate_ci`.
