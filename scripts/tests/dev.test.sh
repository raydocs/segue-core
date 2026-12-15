#!/usr/bin/env bash
set -euo pipefail
dev=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/dev.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export PATH="$tmp:$PATH" XDG_CACHE_HOME="$tmp/cache"
unset CARGO_BUILD_TARGET RUSTFLAGS CARGO_ENCODED_RUSTFLAGS

# Keep the dispatcher tests offline, even on hosts without Subrosa.
printf '#!/bin/sh\necho "cargo $*"\n' > "$tmp/cargo"
printf '#!/bin/sh\necho Linux x86_64\n' > "$tmp/uname"
printf '#!/bin/sh\necho glibc\n' > "$tmp/getconf"
printf '#!/bin/sh\ntouch "$XDG_CACHE_HOME/extracted"\n' > "$tmp/tar"
cat > "$tmp/curl" <<'EOF'
#!/usr/bin/env bash
file=${!#}
echo invalid > "${file##*/}"
EOF
chmod +x "$tmp"/{cargo,uname,getconf,curl,tar}

[[ $("$dev" build segue-ffi) == 'cargo build --locked -p segue-ffi' ]]
[[ $(CARGO_BUILD_TARGET=aarch64-linux-android "$dev" check) == 'cargo check --locked -p segue-cli' ]]
[[ $(RUSTFLAGS=-Dwarnings "$dev" test segue-routing) == 'cargo test --locked -p segue-routing' ]]
for args in 'test segue-fuzz' 'test --workspace' 'build segue-cli --release' 'install'; do
  read -ra argv <<< "$args"
  if "$dev" "${argv[@]}" 2>/dev/null; then
    echo "unexpectedly accepted: $args" >&2
    exit 1
  fi
done

if "$dev" check 2>"$tmp/log"; then
  echo 'invalid signature was accepted or hidden by a Cargo retry' >&2
  exit 1
fi
dirs=("$XDG_CACHE_HOME"/segue-core/subrosa/*)
dir=${dirs[0]}
[[ -d $dir && ! -e $dir/sr && ! -e $XDG_CACHE_HOME/extracted ]]
printf '#!/bin/sh\nexit 0\n' > "$dir/sr"
chmod +x "$dir/sr"
if "$dev" build segue-routing 2>"$tmp/log"; then
  echo 'tampered executable was accepted' >&2
  exit 1
fi
grep -q 'checksum mismatch' "$tmp/log"
