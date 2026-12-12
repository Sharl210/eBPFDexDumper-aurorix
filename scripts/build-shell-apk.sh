#!/usr/bin/env bash
# Builds the Android APK: Rust runner first, then the Kotlin shell that ships it.
#
# APK packaging and signing happen only on GitHub Actions; a local checkout must
# never produce a shippable APK (see scripts/build-apk-actions.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -z "${CLANG:-}" ]]; then
  for candidate in clang-21 clang-20 clang-19 clang-18 clang-17 clang; do
    if command -v "$candidate" >/dev/null 2>&1; then
      candidate_path="$(command -v "$candidate")"
      if "$candidate_path" -print-targets 2>/dev/null | grep 'bpfel' >/dev/null; then
        export CLANG="$candidate_path"
        break
      fi
    fi
  done
fi
: "${CLANG:?host clang with BPF target is required}"
if ! "$CLANG" -print-targets 2>/dev/null | grep 'bpfel' >/dev/null; then
  echo "CLANG=$CLANG does not provide the bpfel target" >&2
  exit 1
fi
: "${ANDROID_HOME:?ANDROID_HOME is required}"
: "${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}"
[[ -f signing/release.keystore ]] || { echo "missing signing/release.keystore" >&2; exit 1; }

NDK="$ANDROID_HOME/ndk/27.2.12479018"
TRIPLE=aarch64-linux-android
export ANDROID_NDK_HOME="$NDK"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"

# 1. Rust runner: the privileged binary the Kotlin shell supervises.
cargo build --release --locked --package ebpf-dex-dumper-aurorix --target "$TRIPLE" --bin eBPFDexDumper
RUNNER="$ROOT/target/$TRIPLE/release/eBPFDexDumper"
[[ -s "$RUNNER" ]] || { echo "runner build produced nothing" >&2; exit 1; }

mkdir -p android-shell/app/src/main/assets
cp "$RUNNER" android-shell/app/src/main/assets/eBPFDexDumper
sha256sum android-shell/app/src/main/assets/eBPFDexDumper | awk '{print $1}' \
  > android-shell/app/src/main/assets/eBPFDexDumper.sha256

# 2. Kotlin shell APK. The shell extracts and hash-checks the runner at runtime.
pushd android-shell >/dev/null
printf 'sdk.dir=%s\n' "$ANDROID_HOME" > local.properties

GRADLE_ARGS=(--no-daemon --stacktrace ":app:testDebugUnitTest" ":app:compileDebugKotlin" ":app:assembleDebug" ":app:assembleRelease")
if [[ -n "${AAPT2_FROM_MAVEN:-}" ]]; then
  # CI runners ship an x86_64 SDK; use the AAPT2 that AGP downloads so the
  # build does not depend on the image's build-tools layout.
  GRADLE_ARGS+=("-Pandroid.aapt2FromMavenOverride=$AAPT2_FROM_MAVEN")
fi

if [[ -x ./gradlew ]]; then
  ./gradlew "${GRADLE_ARGS[@]}"
else
  gradle "${GRADLE_ARGS[@]}"
fi
popd >/dev/null

APK_SRC="android-shell/app/build/outputs/apk/release/app-release.apk"
[[ -f "$APK_SRC" ]] || { echo "Gradle release APK not found: $APK_SRC" >&2; exit 1; }

GRADLE_VERSION="$(sed -n 's/^[[:space:]]*versionName = "\([^"]*\)"/\1/p' android-shell/app/build.gradle.kts)"
if [[ "$GITHUB_REF_TYPE" == "tag" ]]; then
  VERSION="${GITHUB_REF_NAME#v}"
  [[ "$VERSION" == "$GRADLE_VERSION" ]] || {
    echo "release tag $VERSION does not match APK versionName $GRADLE_VERSION" >&2
    exit 1
  }
else
  VERSION="$GRADLE_VERSION"
fi
mkdir -p dist
OUT="dist/eBPFDexDumper-aurorix-${VERSION}-arm64.apk"
# Re-signing is not needed: Gradle already signed with the repo keystore.
cp "$APK_SRC" "$OUT"

BT="$ANDROID_HOME/build-tools/36.0.0"
"$BT/apksigner" verify --verbose "$OUT"
BADGING="$("$BT/aapt2" dump badging "$OUT")"
grep -F "package: name='com.aurorix.ebpfdexdumper'" <<<"$BADGING" >/dev/null
APK_VERSION="$(sed -n "s/^package:.*versionName='\\([^']*\\)'.*/\\1/p" <<<"$BADGING")"
[[ "$APK_VERSION" == "$VERSION" ]] || {
  echo "APK versionName mismatch: $APK_VERSION (expected $VERSION)" >&2
  exit 1
}
EMBEDDED_SHA="$(unzip -p "$OUT" assets/eBPFDexDumper.sha256 | awk '{print $1}')"
RUNNER_SHA="$(unzip -p "$OUT" assets/eBPFDexDumper | sha256sum | awk '{print $1}')"
[[ -n "$EMBEDDED_SHA" && "$EMBEDDED_SHA" == "$RUNNER_SHA" ]] || {
  echo "runner asset/checksum mismatch inside APK" >&2
  exit 1
}
"$BT/apksigner" verify --print-certs "$OUT" | tee dist/apk-cert.txt

EXPECTED_FINGERPRINT="${EXPECTED_CERT_SHA256:?EXPECTED_CERT_SHA256 is required}"
ACTUAL="$(sed -n 's/^Signer #1 certificate SHA-256 digest: //p' dist/apk-cert.txt | tr -d ':' | tr 'A-F' 'a-f' | tr -d '[:space:]')"
if [[ "$ACTUAL" != "$EXPECTED_FINGERPRINT" ]]; then
  echo "release certificate mismatch: $ACTUAL (expected $EXPECTED_FINGERPRINT)" >&2
  exit 1
fi
echo "release certificate: $ACTUAL"

sha256sum "$OUT" > "$OUT.sha256"
echo "APK: $OUT"
cat "$OUT.sha256"
