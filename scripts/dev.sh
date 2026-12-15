#!/usr/bin/env bash
# Native debug loop only. Release, cross-target and workspace gates use Cargo.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ $# -lt 1 || $# -gt 2 || ! $1 =~ ^(build|check|test)$ ]]; then
  echo 'Usage: scripts/dev.sh {build|check|test} [segue-PACKAGE]' >&2
  exit 2
fi
op=$1
package=${2-segue-cli}
if [[ ! $package =~ ^segue-[a-z0-9-]+$ || $package == segue-fuzz ]]; then
  echo 'Choose one non-fuzz workspace package.' >&2
  exit 2
fi

args=("$op" --locked -p "$package")
if [[ $package != segue-cli && $package != segue-routing ]] ||
   [[ -n ${CARGO_BUILD_TARGET:-}${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-} ]] ||
   [[ $(uname -sm) != 'Linux x86_64' ]] || ! getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
  exec cargo "${args[@]}"
fi

version=0.2.0
cache=$(realpath -m "${XDG_CACHE_HOME:-$HOME/.cache}/segue-core/subrosa/$version")
sr=$cache/sr
digest=78e471431cebca205e9859a060abb17d19b569cc66fd13cc0c373ac765d255de

# https://subrosa.sh/docs-text/install.md, manual archive verification.
install_sr() (
  umask 077
  mkdir -p "$cache"
  tmp=$(mktemp -d "$cache/install.XXXXXXXX")
  trap 'rm -rf -- "$tmp"' EXIT
  cd "$tmp"
  archive=subrosa-x86_64-unknown-linux-gnu.tar.gz
  for file in "$archive" "$archive.sha256.sig"; do
    curl -fsSLO --proto '=https' --max-time 120 \
      "https://github.com/rebasedinc/subrosa/releases/download/subrosa-v$version/$file"
  done
  printf '%s\n' 'loadingalias ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBTKsMmaEC5lI60gBO1YhukiNOVX1DSBS3F6ryas5qhf' > signers
  sha256sum "$archive" | ssh-keygen -Y verify -f signers -I loadingalias \
    -n loadingalias/subrosa:cargo-xtask-dist-build -s "$archive.sha256.sig" >&2
  tar -xOzf "$archive" "${archive%.tar.gz}/sr" > sr
  printf '%s  sr\n' "$digest" | sha256sum --check --quiet
  chmod 700 sr
  mv -f sr "$sr"
)

if [[ ! -e $sr ]]; then
  echo "Installing signed Subrosa $version in $cache (use cargo directly to skip)" >&2
  install_sr
elif [[ $(sha256sum < "$sr") != "$digest  -" ]]; then
  echo "Subrosa checksum mismatch: $sr. Remove it or use Cargo directly." >&2
  exit 1
fi

if [[ $op == test ]]; then
  args+=(--verify-reuse)
fi
exec "$sr" "${args[@]}"
