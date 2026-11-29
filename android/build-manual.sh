#!/bin/sh
# build-manual.sh — build the R0NI Wallet debug APK with the raw Android SDK
# tools (aapt2 + javac + d8 + zipalign + apksigner), no Gradle daemon needed.
#
# This is the exact pipeline used to produce the first r0ni-wallet.apk on
# 2026-11-28, on a VM where Gradle's client<->daemon socket IPC hangs
# (Java cross-process localhost sockets stall in that sandbox), so
# `./gradlew assembleDebug` could not run there. On a normal machine,
# prefer `./gradlew assembleDebug` — this script is the fallback.
#
# Required env (defaults match the toolchain installed 2026-11-28):
#   JAVA_HOME          Temurin OpenJDK 17
#   ANDROID_SDK_ROOT   Android SDK with platforms;android-34 + build-tools;34.0.0
#
# Usage:  ./build-manual.sh [output.apk]
set -eu

JAVA_HOME="${JAVA_HOME:-$HOME/workspace/android-toolchain/jdk17}"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/workspace/android-toolchain/sdk}"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

BT="$ANDROID_SDK_ROOT/build-tools/34.0.0"
ANDROID_JAR="$ANDROID_SDK_ROOT/platforms/android-34/android.jar"
SRC="$(cd "$(dirname "$0")" && pwd)/app/src/main"
OUT="${1:-/tmp/r0ni-build/r0ni-wallet.apk}"
B="$(mktemp -d /tmp/r0ni-manual-build.XXXXXX)"
trap 'rm -rf "$B"' EXIT
mkdir -p "$B/gen" "$B/classes" "$B/dex"

# aapt2 link needs a package attribute; AGP normally injects it from the
# namespace in app/build.gradle, so inject it into a temp manifest copy.
sed 's|<manifest xmlns:android="http://schemas.android.com/apk/res/android">|<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.r0ni.wallet">|' \
    "$SRC/AndroidManifest.xml" > "$B/AndroidManifest.xml"

"$BT/aapt2" compile --dir "$SRC/res" -o "$B/compiled.zip"
"$BT/aapt2" link -o "$B/unsigned.apk" -I "$ANDROID_JAR" \
    --manifest "$B/AndroidManifest.xml" -A "$SRC/assets" \
    --java "$B/gen" --min-sdk-version 26 --target-sdk-version 34 \
    --version-code 1 --version-name 0.1.0 "$B/compiled.zip"

javac -encoding UTF-8 -cp "$ANDROID_JAR" -d "$B/classes" \
    $(find "$B/gen" -name '*.java') "$SRC/java/app/r0ni/wallet/MainActivity.java"

"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$B/dex" \
    $(find "$B/classes" -name '*.class')

(cd "$B/dex" && zip -q "$B/unsigned.apk" classes.dex)
"$BT/zipalign" -f -p 4 "$B/unsigned.apk" "$B/aligned.apk"

# Debug keystore (standard Android debug identity) — generated if absent.
KS="$B/debug.keystore"
keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10950 \
    -dname "CN=Android Debug,O=Android,C=US"

mkdir -p "$(dirname "$OUT")"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
    --out "$OUT" "$B/aligned.apk"
"$BT/apksigner" verify "$OUT"
echo "Built: $OUT"
