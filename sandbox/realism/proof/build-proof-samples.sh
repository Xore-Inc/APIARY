#!/usr/bin/env bash
# build-proof-samples.sh: the benign test samples of the #4182 detonation proofs.
#
#   build-proof-samples.sh OUT_DIR [ANDROID_SDK_DIR]
#
# benign-elf-arm64 / benign-elf-amd64: benign-elf.go, built with the
# distribution's Go (static, no cgo). apiary-test.apk: apk/ compiled with the
# JDK and the official Android build tools and platform (fetch-android-sdk.py),
# signed with a throwaway key made here and deleted afterwards. All benign:
# an HTTP request to a fake-internet test name and one to the public connectivity
# check (User-Agent with the run token), a marker file, logs.
set -euo pipefail
out=${1:?OUT_DIR}
sdk=${2:-/var/lib/honeypot-sandbox/android/sdk}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "$here/benign-elf.go" "$work/main.go"
(cd "$work" && go mod init apiarytest >/dev/null 2>&1 &&
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o "$out/benign-elf-arm64" . &&
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$out/benign-elf-amd64" .)
if [[ -d $sdk/build-tools/35.0.0 && -f $sdk/platforms/android-34/android.jar ]]; then
  bt=$sdk/build-tools/35.0.0 jar=$sdk/platforms/android-34/android.jar
  mkdir -p "$work/classes" "$work/dex"
  javac -source 11 -target 11 -classpath "$jar" -d "$work/classes" $(find "$here/apk/src" -name '*.java')
  "$bt/d8" --min-api 26 --lib "$jar" --output "$work/dex" $(find "$work/classes" -name '*.class')
  "$bt/aapt2" compile --dir "$here/apk/res" -o "$work/res.zip"
  "$bt/aapt2" link -o "$work/unsigned.apk" --manifest "$here/apk/AndroidManifest.xml" -I "$jar" "$work/res.zip"
  (cd "$work/dex" && zip -q -j "$work/unsigned.apk" classes.dex)
  "$bt/zipalign" -f 4 "$work/unsigned.apk" "$work/aligned.apk"
  keytool -genkeypair -keystore "$work/key.jks" -storepass apiarytest -keypass apiarytest -alias test \
    -keyalg RSA -keysize 2048 -validity 30 -dname "CN=Apiary Test" >/dev/null 2>&1
  "$bt/apksigner" sign --ks "$work/key.jks" --ks-pass pass:apiarytest --out "$out/apiary-test.apk" "$work/aligned.apk"
  "$bt/apksigner" verify "$out/apiary-test.apk"
fi
(cd "$out" && sha256sum benign-elf-* apiary-test.apk 2>/dev/null)
