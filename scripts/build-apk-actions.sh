#!/usr/bin/env bash
# APK packaging/signing is intentionally restricted to GitHub Actions.
# Local checkouts must never produce a shippable APK.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
  echo "APK build is Actions-only; run the GitHub Actions workflow." >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
: "${ANDROID_HOME:?ANDROID_HOME is required}"
: "${CLANG:?host clang with BPF target is required}"
: "${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}"
[[ -f signing/release.keystore ]] || { echo "missing signing/release.keystore" >&2; exit 1; }

NDK="$ANDROID_HOME/ndk/27.2.12479018"
BT="$ANDROID_HOME/build-tools/36.0.0"
TRIPLE=aarch64-linux-android
export ANDROID_NDK_HOME="$NDK"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android23-clang"

# cargo-apk reads the keystore from these env vars; the manifest also carries
# the same public credentials so the build is reproducible outside CI.
export CARGO_APK_RELEASE_KEYSTORE="$ROOT/signing/release.keystore"
export CARGO_APK_RELEASE_KEYSTORE_PASSWORD="${AURORIX_KEYSTORE_PASSWORD:-aurorix-release-key-v1}"

cargo install cargo-apk --version 0.10.0 --locked

# 1. Core CLI runner for Android, shipped inside the APK assets.
cargo build --release --locked --package ebpf-dex-dumper-aurorix --target "$TRIPLE" --bin eBPFDexDumper
RUNNER="$ROOT/target/$TRIPLE/release/eBPFDexDumper"
[[ -s "$RUNNER" ]] || { echo "runner build produced nothing" >&2; exit 1; }
mkdir -p android-app/assets
cp "$RUNNER" android-app/assets/eBPFDexDumper
sha256sum android-app/assets/eBPFDexDumper | awk '{print $1}' > android-app/assets/eBPFDexDumper.sha256

# 2. APK: cargo-apk builds, aligns and signs in one step.
# cargo-apk's CLI has no --locked flag: verify the lockfile explicitly, then build.
cargo metadata --locked --format-version 1 --no-deps >/dev/null
# cargo-apk 0.10 panics after signing ("Bin is not compatible with Cdylib"), so a
# non-zero exit is tolerated; the signed APK below is the real acceptance gate.
cargo apk build --release --package ebpfdexdumper-aurorix-android --target "$TRIPLE" || \
  echo "cargo-apk exited non-zero; validating the produced APK"

# cargo-apk writes the aligned, signed artifact in this release build directory.
# Use nullglob so a missing artifact is an explicit count failure, not a literal glob.
shopt -s nullglob
# cargo-apk writes both NAME-unaligned.apk and the signed NAME.apk into
# target/<target>/release/apk when --target is used, else target/release/apk.
apk_candidates=()
for candidate in target/"$TRIPLE"/release/apk/*.apk target/release/apk/*.apk; do
  [[ -f "$candidate" ]] || continue
  [[ "$candidate" == *-unaligned.apk ]] && continue
  apk_candidates+=("$candidate")
done
if [[ ${#apk_candidates[@]} -eq 0 ]]; then
  echo "cargo-apk produced no signed APK" >&2
  exit 1
fi
APK="$(ls -t "${apk_candidates[@]}" | head -1)"
EXPECTED_APK="eBPFDexDumper-aurorix-1.0.0-arm64.apk"
if [[ "$(basename "$APK")" != "$EXPECTED_APK" ]]; then
  echo "unexpected cargo-apk artifact name: $(basename "$APK") (expected $EXPECTED_APK)" >&2
  exit 1
fi
VERSION="${GITHUB_REF_NAME#v}"
mkdir -p dist
OUT="dist/eBPFDexDumper-aurorix-${VERSION}-arm64.apk"
# Never re-run zipalign on a signed APK: it invalidates the signature.
cp "$APK" "$OUT"

"$BT/apksigner" verify --verbose "$OUT"
"$BT/aapt2" dump badging "$OUT" | grep -F "package: name='com.aurorix.ebpfdexdumper'" >/dev/null
"$BT/apksigner" verify --print-certs "$OUT" | tee dist/apk-cert.txt
grep -F "F5:4B:56:80:67:2C:2C:6D:F6:72:5A:F8:F2:2A:58:59:D9:D1:87:20:09:ED:BE:FD:D7:93:9E:C5:28:6F:4B:77" dist/apk-cert.txt >/dev/null

sha256sum "$OUT" > "$OUT.sha256"
echo "APK: $OUT"
cat "$OUT.sha256"
