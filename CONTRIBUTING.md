# Contributing

Thanks for helping improve `xray-rust`. The project prioritizes security,
protocol compatibility, and bounded resource use over feature breadth.

## Development setup

- Use the Rust toolchain pinned in `rust-toolchain.toml`.
- Keep `Cargo.lock` updated and committed.
- Run commands from the repository root.
- Never commit production endpoints, VPN profiles, credentials, private keys,
  personal signing settings, or unredacted logs.

### Daily Rust commands

Use `scripts/dev.sh {check|build|test} [package]` for one native debug package
(default `segue-cli`). On Linux x86-64 glibc, `segue-cli` and `segue-routing`
use Subrosa 0.2.0 in [Cargo trial mode](https://subrosa.sh/docs-text/quickstart.md).
Other packages and hosts, `CARGO_BUILD_TARGET`, `RUSTFLAGS` and
`CARGO_ENCODED_RUSTFLAGS` select Cargo. Both paths use `--locked`.

On first use the helper needs curl, tar, GNU coreutils and OpenSSH with
`ssh-keygen -Y verify`. It [verifies the archive signature](https://subrosa.sh/docs-text/install.md)
before extraction and checks the pinned executable digest on every run.
The executable lives under `${XDG_CACHE_HOME:-$HOME/.cache}/segue-core/subrosa/0.2.0/`.
Subrosa shares its store across worktrees. Run `debug/segue` under the
`target/.subrosa/` directory printed by the build, not Cargo's `target/debug/segue`.

`scripts/dev.sh test` requests `--verify-reuse` on Subrosa. A plain `sr test`
can reuse a previous pass without running the case. See the
[measurements and limitations](docs/subrosa.md) before widening the default.

To roll back, run `cargo check --locked -p segue-cli` (or `cargo build` / `cargo test`
with the same arguments). No manifest conversion or cache cleanup is needed.
The helper propagates failures without retrying them under another tool.

### Required validation

Keep Cargo for full and security-sensitive validation, CI, release profiles,
FFI, Android, Apple and other cross builds. Run the following before submitting:

```sh
bash scripts/tests/dev.test.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -W clippy::perf -W clippy::suspicious
cargo test --workspace --exclude segue-fuzz --all-targets --locked
bash scripts/tests/check-mobile-toolchains.test.sh
bash scripts/tests/check-public-fixtures.test.sh
```

Platform changes should also run the relevant checks documented in
`docs/mobile-testing.md`.

Configuration changes must keep the shared parser field registry, accepted and
rejected tooling fixtures, and generated `docs/config-contract.json` in sync.
Regenerate it with `cargo run --locked -p segue-config --example config_contract`;
see [configuration tooling](docs/config-tooling.md) for the output command and
focused parser/CLI checks. Do not advertise an ignored input as runtime support.

Protocol compatibility changes should update the relevant entries in
[Xray-core differences and verification gaps](docs/xray-core-differences.md),
distinguishing tested behavior, source-derived conclusions, and pending checks.

Before publishing or rewriting a branch, scan all reachable history as
documented in `docs/verification.md`. The history scan fails if a retired
live-profile value is carried by any commit other than the two pre-release
commits grandfathered in `scripts/tests/check-json-fixture-safety.py`; that
disclosure is recorded in `SECURITY.md`. Do not extend the allowlist to cover
new commits — remove the value instead.

## Pull requests

- Keep each change focused and explain its user-visible behavior.
- Add a regression test for bug and security fixes.
- Add or update a benchmark for performance claims.
- Document compatibility changes and rejected configuration fields.
- Describe any FFI ABI, lifecycle, ownership, or threading impact.
- Use synthetic values from RFC documentation ranges in examples and tests.
- Update user-facing documentation in the same pull request.

Performance pull requests should include the command, workload, build profile,
hardware context, and before/after measurements. Do not infer improvements from
debug builds.

Security reports belong in the private process described in `SECURITY.md`, not
in a public pull request.
