#!/usr/bin/env bash
# Build the Rust packet helper and put it where the dashboard looks for it.
#
# The helper is never linked into the Go binary: it is a subprocess speaking
# JSONL (protocol v1), which is what keeps `CGO_ENABLED=0` builds working.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if ! command -v cargo >/dev/null 2>&1; then
  cat >&2 <<'MSG'
cargo not found; the helper cannot be built without a Rust toolchain.

  sudo apt install cargo
    # or, for a current toolchain:
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

The rest of the dashboard works without it; the Network VAPT tool reports the
missing helper instead of silently finding nothing.
MSG
  exit 1
fi

cd netprobe
if [ -f Cargo.lock ]; then
  cargo build --release --locked
else
  echo "netprobe: no Cargo.lock yet — building without --locked and writing one." >&2
  cargo build --release
  echo "netprobe: commit netprobe/Cargo.lock so later builds are reproducible." >&2
fi
cd ..

mkdir -p bin
cp netprobe/target/release/netprobe bin/netprobe
chmod +x bin/netprobe

# cp replaces the inode, so a previously granted capability does not survive a
# rebuild. Say it plainly instead of printing a hint that looks optional.
if command -v getcap >/dev/null 2>&1; then
  if getcap ./bin/netprobe | grep -q cap_net_raw; then
    echo "netprobe built at ./bin/netprobe (raw-socket capability present)"
    exit 0
  fi
  echo "netprobe built at ./bin/netprobe — capability is NOT set on this build" >&2
else
  echo "netprobe built at ./bin/netprobe"
fi

cat <<'MSG'

Raw sockets need a capability. Grant it (again after every rebuild, because the
copy replaces the file):

  sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netprobe

Without it the helper exits 3 and the run records a permission error you can
read in the UI.
MSG
