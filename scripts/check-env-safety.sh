#!/usr/bin/env bash
# Static guard: the tool must never mutate the device's security or root state.
#
# This runs in CI and locally. It scans Rust/C sources (not vendored kernel
# headers) for privileged state changes that the project explicitly forbids:
# SELinux policy, mounts, file relabelling, root-hiding managers, OAT deletion.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Fragments keep this script out of its own match set.
BANNED=(
  "seten""force"
  "restore""con"
  "ch""con"
  "mount -o rem""ount"
  "mount -t ""bpf"
  "magisk""hide"
  "ksu""hide"
  "deny""list"
  "remove_dir_all.*""oat"
  "pm ""install"
)

status=0
for pattern in "${BANNED[@]}"; do
  hits=$(grep -rInE "$pattern" --include='*.rs' --include='*.c' --include='*.h' \
          src android-app/src bpf 2>/dev/null | grep -v 'vmlinux' || true)
  if [[ -n "$hits" ]]; then
    echo "forbidden device mutation ($pattern):" >&2
    echo "$hits" >&2
    status=1
  fi
done

# Command execution must be read-only: su is only allowed to launch the runner.
if grep -rInE 'Command::new\("(setenforce|mount|chcon|restorecon)"' src android-app/src 2>/dev/null; then
  echo "forbidden privileged command execution" >&2
  status=1
fi

if [[ $status -ne 0 ]]; then
  echo "environment-safety check failed" >&2
  exit 1
fi
echo "environment-safety check: clean"
