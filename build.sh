#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

export ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$(ls -d "$ANDROID_HOME"/ndk/* | head -n 1)}"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
echo "sdk.dir=$ANDROID_HOME" > local.properties
chmod +x gradlew

echo "=== 1. Building pure-Rust core (4 ABIs, 16 KB aligned, opt-level=3) ==="
cd rust-core
RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo ndk -t armeabi-v7a -t arm64-v8a -t x86 -t x86_64 --platform 24 \
  -o ../app/src/main/jniLibs -- build --release
cd ..

echo "=== 2. Building Rust Manager Release APK ==="
./gradlew :app:assembleRelease --console=plain
ls -lh app/build/outputs/apk/release/*.apk
