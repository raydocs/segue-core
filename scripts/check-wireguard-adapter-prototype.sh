#!/usr/bin/env bash
set -euo pipefail
# Keep this existing gate tied to Xray even if a native run was selected outside it.
unset NATIVE_WIREGUARD_BINARY

readonly WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly CHECKOUT="${XRAY_CORE_CHECKOUT:-"$WORKSPACE_ROOT/Xray-core"}"
readonly TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEST_ROOT"' EXIT

# GotaTun 0.11.0 and the two sub-crates Segue patches, as published on
# crates.io (upstream commit 5cd41ce414c4bfb805f58f29cebc8f2eac9e73ee).
# gotatun-crypto is used unchanged from the registry.
# GOTATUN_CRATES optionally names a directory holding these .crate files.
readonly CRATES='
gotatun 0.11.0 c1d24dcf52b10064d1e4a2b6484bef201dd5fc1c8d7fab0759bfa212569694e5
gotatun-noise 0.1.0 9133fc92d58494ddcc53952b40be1020c46303414405260a10abd4196b5936ed
gotatun-packet 0.1.0 cf7921051f103446468150a29346d36d21cfd42fddcaf3f86febc9897abfebcf
'
mkdir -p "$TEST_ROOT/source"
while read -r name version sha; do
  [[ -n "$name" ]] || continue
  archive="$TEST_ROOT/$name-$version.crate"
  if [[ -n "${GOTATUN_CRATES:-}" ]]; then
    cp "$GOTATUN_CRATES/$name-$version.crate" "$archive"
  else
    curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 --retry 3 \
      --user-agent 'xray-rust-vendor-provenance/1.0' \
      "https://static.crates.io/crates/$name/$name-$version.crate" --output "$archive"
  fi
  printf '%s  %s\n' "$sha" "$archive" | shasum -a 256 --check -
  tar -xzf "$archive" -C "$TEST_ROOT"
  mv "$TEST_ROOT/$name-$version" "$TEST_ROOT/source/$name"
  patch --directory "$TEST_ROOT/source/$name" -p1 --fuzz=0 --batch --forward \
    < "$WORKSPACE_ROOT/vendor/$name/XRAY-PATCH.diff"
  diff -ruN --exclude XRAY-PATCH.diff --exclude XRAY-PATCH.md \
    --exclude LICENSE --exclude LICENSE-CLOUDFLARE \
    "$TEST_ROOT/source/$name" "$WORKSPACE_ROOT/vendor/$name"
done <<<"$CRATES"
readonly SOURCE="$TEST_ROOT/source"
if [[ "${1:-}" == --verify-vendor-only ]]; then
  echo "verified vendored GotaTun against checksum-pinned crates and patches"
  exit 0
fi
if [[ $# != 0 ]]; then
  echo "usage: $0 [--verify-vendor-only]" >&2
  exit 2
fi
python3 - "$WORKSPACE_ROOT" "$CHECKOUT" <<'PY'
import importlib.util
import sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("oracle_verification", Path(sys.argv[1]) / "scripts/verify-oracle-fixtures.py")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
module.verify_xray_core_checkout(Path(sys.argv[2]))
PY

mkdir -p "$SOURCE/gotatun/examples"
cp "$WORKSPACE_ROOT/tools/wireguard-adapter-prototype/main.rs" \
   "$SOURCE/gotatun/examples/xray_adapter_probe.rs"
# The published manifest turns off example discovery.
printf '\n[[example]]\nname = "xray_adapter_probe"\npath = "examples/xray_adapter_probe.rs"\n' \
  >> "$SOURCE/gotatun/Cargo.toml"

env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" build -mod=readonly -o "$TEST_ROOT/xray" ./main

# The three patched crates form one test workspace; the committed lockfile
# is upstream 0.11.0's, pruned of gotatun-cli and gotatun-crypto's path entry.
cat > "$SOURCE/Cargo.toml" <<'TOML'
[workspace]
resolver = "2"
members = ["gotatun", "gotatun-noise", "gotatun-packet"]

[patch.crates-io]
gotatun-noise = { path = "gotatun-noise" }
gotatun-packet = { path = "gotatun-packet" }
TOML
cp "$WORKSPACE_ROOT/tools/wireguard-adapter-prototype/Cargo.lock" "$SOURCE/Cargo.lock"

cd "$SOURCE"
readonly BUILD_TARGET="${WIREGUARD_PROBE_TARGET_DIR:-"$WORKSPACE_ROOT/target/wireguard-adapter-prototype"}"
readonly HOST_TRIPLE="$(rustc +1.96.0 -vV | sed -n 's/^host: //p')"
readonly RUNNER_ENV="CARGO_TARGET_$(printf '%s' "$HOST_TRIPLE" | tr '[:lower:]-' '[:upper:]_')_RUNNER"
# Upstream's cargo runner uses sudo for real TUN examples. This injected IP
# adapter needs no privileges. Override the runner for library tests, and
# build and execute the probe directly. Test/build on the current host.
env -u CARGO_BUILD_TARGET "$RUNNER_ENV=env" CARGO_TARGET_DIR="$BUILD_TARGET" \
  cargo +1.96.0 test --locked -p gotatun -p gotatun-noise -p gotatun-packet \
  --no-default-features --features gotatun/aws-lc-rs,gotatun/device --lib
env -u CARGO_BUILD_TARGET CARGO_TARGET_DIR="$BUILD_TARGET" \
  cargo +1.96.0 build --locked -p gotatun --no-default-features \
  --features aws-lc-rs,device --example xray_adapter_probe
XRAY_WIREGUARD_BINARY="$TEST_ROOT/xray" "$BUILD_TARGET/debug/examples/xray_adapter_probe"

cd "$WORKSPACE_ROOT"
XRAY_WIREGUARD_BINARY="$TEST_ROOT/xray" \
  cargo +1.96.0 test --locked -p segue-wireguard --lib \
  --test lifecycle --test interop --test multi_peer_tests \
  -- --include-ignored --nocapture
XRAY_WIREGUARD_BINARY="$TEST_ROOT/xray" \
  cargo +1.96.0 test --locked -p segue-engine --lib --test wireguard_runtime_tests \
  --test runtime_data_path_tests wireguard_runtime_ -- --ignored --nocapture
