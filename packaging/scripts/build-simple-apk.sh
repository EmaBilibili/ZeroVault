#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

export JAVA_HOME="/usr/lib/jvm/java-21-openjdk"
export ANDROID_HOME="/home/rayoperonizador/Android/Sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
export VITE_APP_MODE="simple"
export ZV_SIMPLE="1"

BUILD_TOOLS_DIR="$(ls -1 "$ANDROID_HOME/build-tools" | sort -V | tail -n 1)"
BUILD_TOOLS="$ANDROID_HOME/build-tools/$BUILD_TOOLS_DIR"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"
AAPT2="$BUILD_TOOLS/aapt2"
ADB="$ANDROID_HOME/platform-tools/adb"

KEYSTORE="/home/rayoperonizador/.config/zerovault/android-release.jks"
PASS_FILE="/home/rayoperonizador/.config/zerovault/android-release.pass"
KEY_ALIAS="zerovault"

VERSION="0.6.7"
APK_NAME="ZeroVault-Facil-v${VERSION}-arm64.apk"
OUT_DIR="$ROOT_DIR/dist-android"
OUT_APK="$OUT_DIR/$APK_NAME"
ALIGNED_APK="/tmp/zerovault-simple-aligned.apk"
UNSIGNED_APK="$ROOT_DIR/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk"

cleanup() {
  rm -f "$ALIGNED_APK" "$OUT_DIR"/*.idsig
}
trap cleanup EXIT

for req in "$JAVA_HOME" "$ANDROID_HOME" "$NDK_HOME" "$ZIPALIGN" "$APKSIGNER" "$AAPT2" "$KEYSTORE" "$PASS_FILE"; do
  if [[ ! -e "$req" ]]; then
    echo "ERROR: Missing required path: $req" >&2
    exit 1
  fi
done

cd "$ROOT_DIR"

echo "==> Building ZeroVault Fácil (com.zerovault.simple) arm64 APK..."
npm run tauri android build -- --apk --target aarch64 --config src-tauri/tauri.android.conf.json

if [[ ! -f "$UNSIGNED_APK" ]]; then
  echo "ERROR: Expected unsigned APK not found at $UNSIGNED_APK" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
rm -f "$ALIGNED_APK" "$OUT_APK" "$OUT_DIR"/*.idsig

echo "==> Aligning APK..."
"$ZIPALIGN" -f -p 4 "$UNSIGNED_APK" "$ALIGNED_APK"

echo "==> Signing APK..."
# Do NOT pass --key-pass; reusing the same file: path causes an EOF error in apksigner.
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "file:$PASS_FILE" \
  --out "$OUT_APK" \
  "$ALIGNED_APK"

echo "==> Verifying alignment, signature, and badging..."
"$ZIPALIGN" -c 4 "$OUT_APK"
"$APKSIGNER" verify --print-certs "$OUT_APK"

BADGING="$("$AAPT2" dump badging "$OUT_APK")"
PKG_LINE="$(printf '%s\n' "$BADGING" | grep '^package:' | head -n 1)"
LABEL_LINE="$(printf '%s\n' "$BADGING" | grep '^application-label:' | head -n 1)"
echo "$PKG_LINE"
echo "$LABEL_LINE"

if ! printf '%s\n' "$PKG_LINE" | grep -qF "name='com.zerovault.simple'"; then
  echo "ERROR: Unexpected package name in badging (expected com.zerovault.simple)" >&2
  exit 1
fi

if ! printf '%s\n' "$LABEL_LINE" | grep -qF "application-label:'ZeroVault Fácil'"; then
  echo "ERROR: Unexpected application label in badging (expected 'ZeroVault Fácil')" >&2
  exit 1
fi

cleanup
echo "==> Verified output: $OUT_APK ($(du -h "$OUT_APK" | awk '{print $1}'))"

if command -v "$ADB" >/dev/null 2>&1; then
  SERIAL="$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
  if [[ -n "$SERIAL" ]]; then
    echo "==> Device connected ($SERIAL). Installing ZeroVault Fácil side-by-side..."
    "$ADB" -s "$SERIAL" install -r --user 0 "$OUT_APK"
    echo "==> Pushing copy to /sdcard/Download/$APK_NAME..."
    "$ADB" -s "$SERIAL" push "$OUT_APK" "/sdcard/Download/$APK_NAME"
    "$ADB" -s "$SERIAL" shell am broadcast \
      -a android.intent.action.MEDIA_SCANNER_SCAN_FILE \
      -d "file:///sdcard/Download/$APK_NAME"
    echo "==> Installed and copied to device $SERIAL."
  else
    echo "==> No authorized adb device connected; skipping install/push."
  fi
else
  echo "==> adb not found at $ADB; skipping install/push."
fi
