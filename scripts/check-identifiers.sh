#!/usr/bin/env bash
# Fail when retired product identities leak into the repository or build outputs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Patterns are built from fragments so this script does not match itself.
LEGACY_PKG="com.yi""yuan"
LEGACY_BRAND="yi""yuan"

status=0
scan() {
  local label="$1"; shift
  local hits
  hits="$("$@" 2>/dev/null | grep -inE "${LEGACY_PKG}|${LEGACY_BRAND}" || true)"
  if [[ -n "$hits" ]]; then
    echo "legacy identity found in $label:" >&2
    echo "$hits" >&2
    status=1
  fi
}

# 1. Tracked source and docs (binary-safe, excludes build output).
git ls-files --cached --others --exclude-standard -z | while IFS= read -r -d '' file; do
  case "$file" in
    *.png|*.jpg|*.webp|*.jks|*.keystore|*.p12) continue ;;
  esac
  if grep -inE "${LEGACY_PKG}|${LEGACY_BRAND}" "$file" >/dev/null 2>&1; then
    echo "$file" >> /tmp/aurorix-legacy-hits.txt
  fi
done
if [[ -s /tmp/aurorix-legacy-hits.txt ]]; then
  echo "legacy identity found in tracked files:" >&2
  cat /tmp/aurorix-legacy-hits.txt >&2
  rm -f /tmp/aurorix-legacy-hits.txt
  status=1
else
  rm -f /tmp/aurorix-legacy-hits.txt
fi

# 2. Built APK contents (only when an APK is present, e.g. in CI).
shopt -s nullglob
for apk in dist/*.apk target/*/release/apk/*.apk; do
  [[ -f "$apk" ]] || continue
  if unzip -p "$apk" classes.dex 2>/dev/null | grep -aqE "${LEGACY_PKG}|${LEGACY_BRAND}"; then
    echo "legacy identity found inside $apk" >&2
    status=1
  fi
  if unzip -p "$apk" AndroidManifest.xml 2>/dev/null | grep -aqE "${LEGACY_PKG}|${LEGACY_BRAND}"; then
    echo "legacy identity found in manifest of $apk" >&2
    status=1
  fi
done

if [[ $status -ne 0 ]]; then
  echo "identifier check failed" >&2
  exit 1
fi
echo "identifier check: clean"
