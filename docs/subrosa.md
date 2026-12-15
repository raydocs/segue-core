# Native Rust development trial

Use [the development helper](../CONTRIBUTING.md#daily-rust-commands) for
`segue-cli` and `segue-routing` on Linux x86-64 glibc. The largest saving was
building the CLI in another worktree. An unchanged CLI test run still took
about 1.5 seconds. These are development timings, not runtime benchmarks.

## What ran

On 2026-12-15, two detached worktrees of `796ff9b` shared a Linux orb (4 vCPU,
7.8 GiB RAM, no swap), the Cargo registry and a new `SUBROSA_STORE`. Each had
its own empty `target/`. Both tools used rustup's rustc 1.96.0 (`ac68faa20`).
The [official signature check](https://subrosa.sh/docs-text/install.md) on the
GNU/Linux x64 archive returned `SHA256:tJ8Cd3aEWFm3WQuXiLyqhyb9VSo1W2c5AzXv+ZvXOXA`.
`sr --version` reported 0.2.0 (`02146cb950750e4c58e775708b0b5304ec02d020`).

Run each tool separately from the root, in order, for each package. Start with
`segue-routing`, then `segue-cli`. Tool installation, fetching the compiler
manifest and `sr build --plan` are outside the timings. No filesystem cache
flush; the CLI starts with routing dependencies already built. Only the first
routing build starts without compilation results.

```sh
pkg=segue-routing
for tool in cargo sr; do
  for op in build check test; do
    /usr/bin/time -f '%x %e %U %S %M' "$tool" "$op" --locked -p "$pkg" -j 4
  done
done
sr --format json test --locked -p "$pkg" -j 4 --verify-reuse
```

For the measurements, add `--format json` to each `sr` invocation. Compare
`case` names and outcomes with Cargo's libtest output and check exit codes.
Repeat unchanged, in the second worktree, and after the same new source edit
for both tools. Do not time a revert: it can restore a cached result.

## Elapsed seconds, Cargo / sr

| Package and state | Build | Check | Test (executed) |
|---|---:|---:|---:|
| CLI, first | 114.94 / 110.92 | 44.49 / 44.50 | 9.56 / 7.86 |
| CLI, unchanged | 0.26 / 0.13 | 0.19 / 0.06 | 1.55 / 1.31 |
| CLI, edit (median of three) | 4.09 / 2.25 | 0.86 / 0.41 | 4.71 / 2.24 |
| CLI, second worktree | 113.10 / 1.21 | 45.59 / 0.24 | 10.29 / 7.17 |
| Routing, first | 10.94 / 5.07 | 3.03 / 2.87 | 3.04 / 2.27 |
| Routing, unchanged | 0.11 / 0.01 | 0.11 / 0.01 | 0.37 / 0.21 |
| Routing, edit | 0.45 / 0.35 | 0.26 / 0.18 | 1.00 / 0.91 |
| Routing, second worktree | 4.85 / 0.36 | 2.99 / 0.01 | 2.19 / 0.30 |

Single samples except the CLI edits: rewrite `is_config_flag` with `matches!`,
reverse its patterns, then use reversed comparisons. The first edit after the
second worktree **regressed** (build 4.42 / 8.33, check 1.09 / 1.51). The next
two builds took 4.09 / 2.25 and 3.64 / 2.22, alternating which tool ran first.
The unchanged helper itself, including the digest check, took 0.10 / 0.06 / 1.56
seconds for CLI build, check and test respectively.

The first CLI build used 303.33 / 297.07 CPU seconds and 1,815 / 1,419 MiB
maximum RSS (GNU time, largest process, not simultaneous total). In worktree
two it used 301.05 / 0.44 CPU seconds; sr reused 334 of 338 build actions.
Across both worktrees `du -sm` counted 10,727 MiB in Cargo debug directories
and 3,974 MiB in the sr store plus trial outputs, counting hard links once.
Keeping both caches costs extra space.

## Correctness and limits

- Both CLI builds emitted identical configuration contracts and identical
  reports and exit codes for `examples/freedom.json` and invalid JSON. The CLI
  build plans agreed on feature unions by package name (243 names).
- The same 28 CLI cases passed and two external interop cases stayed ignored.
  Routing passed 60 cases, then 61 after adding a version assertion. Changing
  it to fail made both tools fail. Both rejected an unused variable too.
- Unchanged tests above use `--verify-reuse` for sr. Plain `sr test` took
  0.04 s for routing **without running any of the 60 passes**. With verification,
  all 60 had `status: "exit 0"` and `reused: null` even though `verified` was
  zero. Inspect individual cases, not just the build or pass totals.
- Trial diagnostics flag resolver, test layout, fuzz targets, audit and deny
  policy differences. Do not import the manifests. These samples do not cover
  all features, all targets, mobile libraries, releases or other hosts. Keep
  the [Cargo gates](verification.md) and platform build scripts authoritative.
